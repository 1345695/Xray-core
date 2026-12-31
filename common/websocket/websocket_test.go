package websocket

import (
	"bufio"
	"bytes"
	"compress/flate"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/buf"
)

func TestEcho(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Sec-WebSocket-Extensions") != "" {
			t.Error("client offered extensions")
		}
		c, err := Upgrade(w, r, "")
		if err != nil {
			t.Error(err)
			return
		}
		buf.Copy(buf.NewReader(c), c)
		c.Close()
	}))
	defer s.Close()
	for _, userAgent := range []string{"Chrome/159.0.0.0", "Firefox/162.0"} {
		conn, err := net.Dial("tcp", s.Listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		c, err := Client(t.Context(), conn, "/", http.Header{"Host": {"example.com"}, "User-Agent": {userAgent}})
		if err != nil {
			t.Fatal(err)
		}
		for _, size := range []int{0, 1, 7, 125, 126, 1001, 65535, 65536, 200000} {
			want := bytes.Repeat([]byte("0123456"), size/7+1)[:size]
			go c.Write(want)
			got := make([]byte, size)
			if _, err := io.ReadFull(c, got); err != nil || !bytes.Equal(got, want) {
				t.Fatalf("%d bytes: %v", size, err)
			}
		}
		c.Ping()
		c.writeFrame(opClose, nil, 0)
		if _, err := c.Read(make([]byte, 1)); err != io.EOF {
			t.Error("after closing: ", err)
		}
		c.Close()
	}
}

func TestRequest(t *testing.T) {
	header := http.Header{"X-B": {"1\r\n"}, "X-A": {"2"}, "Host": {"example.com"}, "Sec-Websocket-Key": {"key"}, "Origin": {""}}
	want := "GET //a?b HTTP/1.1\r\nHost: example.com\r\nX-A: 2\r\nX-B: 1\r\nSec-WebSocket-Key: key\r\n\r\n"
	if got := string(request("//a?b", header, chromiumOrder)); got != want {
		t.Error(got)
	}
}

func TestCompressedMessages(t *testing.T) {
	client, server := net.Pipe()
	c := &Conn{Conn: client, reader: bufio.NewReader(client), client: true}
	text := strings.Repeat("the second message refers to the first one. ", 3000)
	go func() {
		var b bytes.Buffer
		w, _ := flate.NewWriter(&b, flate.BestCompression)
		for range 2 {
			b.Reset()
			io.WriteString(w, text)
			w.Flush()
			p := bytes.TrimSuffix(b.Bytes(), []byte{0, 0, 0xff, 0xff})
			server.Write([]byte{rsv1Bit | opText, 1, p[0]}) // in two frames
			server.Write(append([]byte{finBit | opContinuation, 126, byte((len(p) - 1) >> 8), byte(len(p) - 1)}, p[1:]...))
		}
		server.Write([]byte{rsv1Bit | opText, 2, 3, 0, finBit | opContinuation, 1, 0}) // goes on after a final block
		server.Write([]byte{finBit | opBinary, 5, 'p', 'l', 'a', 'i', 'n'})
	}()
	client.SetDeadline(time.Now().Add(5 * time.Second))
	got := make([]byte, 2*len(text)+5)
	if _, err := io.ReadFull(c, got); err != nil || string(got) != text+text+"plain" {
		t.Error(err)
	}
}

// readFrames discards total payload bytes of frames from r and returns the
// payload size of each, checking that every frame is final and has op.
func readFrames(r *bufio.Reader, total int, op byte) ([]int, error) {
	var sizes []int
	for got := 0; got < total; {
		h := make([]byte, 2)
		if _, err := io.ReadFull(r, h); err != nil {
			return nil, err
		}
		if h[0]&finBit == 0 || h[0]&0xf != op {
			return nil, fmt.Errorf("unexpected frame header %x", h[0])
		}
		n := uint64(h[1] &^ maskBit)
		switch n {
		case 126:
			var ext [2]byte
			if _, err := io.ReadFull(r, ext[:]); err != nil {
				return nil, err
			}
			n = uint64(binary.BigEndian.Uint16(ext[:]))
		case 127:
			var ext [8]byte
			if _, err := io.ReadFull(r, ext[:]); err != nil {
				return nil, err
			}
			n = binary.BigEndian.Uint64(ext[:])
		}
		if h[1]&maskBit != 0 {
			var key [4]byte
			if _, err := io.ReadFull(r, key[:]); err != nil {
				return nil, err
			}
		}
		if _, err := io.CopyN(io.Discard, r, int64(n)); err != nil {
			return nil, err
		}
		sizes = append(sizes, int(n))
		got += int(n)
	}
	return sizes, nil
}

func TestFrameSizes(t *testing.T) {
	payload := make([]byte, 100<<10)
	for i := range payload {
		payload[i] = byte(i)
	}
	third := len(payload) / 3
	for _, tc := range []struct {
		name   string
		client bool
		limit  int
	}{
		{"client", true, clientFrameSize},
		{"server", false, serverFrameSize},
	} {
		for _, write := range []struct {
			name string
			op   byte
			fn   func(*Conn, []byte) error
		}{
			{"Write", opBinary, func(c *Conn, b []byte) error {
				_, err := c.Write(b)
				return err
			}},
			{"WriteMultiBuffer", opBinary, func(c *Conn, b []byte) error {
				return c.WriteMultiBuffer(buf.MultiBuffer{
					buf.FromBytes(b[:third]),
					buf.FromBytes(b[third : 2*third]),
					buf.FromBytes(b[2*third:]),
				})
			}},
			{"WriteText", opText, func(c *Conn, b []byte) error {
				return c.WriteText(b)
			}},
		} {
			t.Run(tc.name+"/"+write.name, func(t *testing.T) {
				conn, peer := net.Pipe()
				defer conn.Close()
				defer peer.Close()
				c := newConn(conn, bufio.NewReader(conn), tc.client, false)
				peer.SetDeadline(time.Now().Add(5 * time.Second))

				sizesCh := make(chan []int, 1)
				errCh := make(chan error, 1)
				go func() {
					sizes, err := readFrames(bufio.NewReader(peer), len(payload), write.op)
					if err != nil {
						errCh <- err
						return
					}
					sizesCh <- sizes
				}()

				if err := write.fn(c, payload); err != nil {
					t.Fatal(err)
				}
				select {
				case sizes := <-sizesCh:
					total, largest := 0, 0
					for _, size := range sizes {
						if size > tc.limit {
							t.Fatalf("frame of %d bytes exceeds limit %d", size, tc.limit)
						}
						if size > largest {
							largest = size
						}
						total += size
					}
					if total != len(payload) {
						t.Fatalf("sent %d bytes in frames, want %d", total, len(payload))
					}
					if want := min(tc.limit, len(payload)); largest != want {
						t.Fatalf("largest frame is %d bytes, want %d", largest, want)
					}
				case err := <-errCh:
					t.Fatal(err)
				case <-time.After(5 * time.Second):
					t.Fatal("timed out waiting for frames")
				}
			})
		}
	}
}

type recordingConn struct {
	net.Conn
	writes []int
}

func (c *recordingConn) Write(b []byte) (int, error) {
	c.writes = append(c.writes, len(b))
	return len(b), nil
}

func TestClientFrameFitsTLSRecord(t *testing.T) {
	rec := &recordingConn{}
	c := newConn(rec, nil, true, false)
	c.maxFrame = tlsRecordSize
	if _, err := c.Write(make([]byte, 3*clientFrameSize)); err != nil {
		t.Fatal(err)
	}
	if len(rec.writes) != 3 {
		t.Fatalf("got %d writes, want 3", len(rec.writes))
	}
	for i, n := range rec.writes {
		if n != tlsRecordSize {
			t.Fatalf("write %d is %d bytes, want one full TLS record (%d bytes)", i, n, tlsRecordSize)
		}
	}
}
