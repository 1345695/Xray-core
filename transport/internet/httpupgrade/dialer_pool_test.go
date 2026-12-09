package httpupgrade

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	stdnet "net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
	itls "github.com/xtls/xray-core/transport/internet/tls"
)

func selfSignedCert(t *testing.T) (tls.Certificate, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "localhost"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{"localhost"},
		IPAddresses:           []stdnet.IP{stdnet.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(der)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, sum[:]
}

// startUpgradeServer answers the HTTP Upgrade request with 101 and keeps the
// connection open, counting completed TLS handshakes.
func startUpgradeServer(t *testing.T, cert tls.Certificate) (stdnet.Listener, *atomic.Int32) {
	t.Helper()
	ln, err := stdnet.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var handshakes atomic.Int32
	tlsLn := tls.NewListener(ln, &tls.Config{GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
		handshakes.Add(1)
		return &cert, nil
	}})
	go func() {
		for {
			conn, err := tlsLn.Accept()
			if err != nil {
				return
			}
			go func(c stdnet.Conn) {
				defer c.Close()
				br := bufio.NewReader(c)
				for {
					line, err := br.ReadString('\n')
					if err != nil {
						return
					}
					if line == "\r\n" {
						break
					}
				}
				if _, err := io.WriteString(c, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n"); err != nil {
					return
				}
				_, _ = io.Copy(io.Discard, c)
			}(conn)
		}
	}()
	t.Cleanup(func() { tlsLn.Close() })
	return ln, &handshakes
}

// TestDialReusesPooledTCPConnection checks that httpupgrade obtains its socket
// from the pool of pre-dialed TCP connections, while the TLS handshake and the
// HTTP upgrade still run per request.
func TestDialReusesPooledTCPConnection(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping pool integration test in short mode")
	}
	t.Setenv("XRAY_TCP_POOL_SIZE", "5")
	if internet.TCPPoolStatistics().Size == 0 {
		t.Skip("TCP connection pool is disabled")
	}
	cert, pin := selfSignedCert(t)
	ln, handshakes := startUpgradeServer(t, cert)
	tcpAddr := ln.Addr().(*stdnet.TCPAddr)
	dest := net.TCPDestination(net.ParseAddress(tcpAddr.IP.String()), net.Port(tcpAddr.Port))

	streamSettings := &internet.MemoryStreamConfig{
		ProtocolSettings: &Config{Path: "/"},
		SecuritySettings: &itls.Config{
			ServerName:           "localhost",
			PinnedPeerCertSha256: [][]byte{pin},
		},
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	first, err := Dial(ctx, dest, streamSettings)
	if err != nil {
		t.Fatalf("first dial: %v", err)
	}
	first.Close()

	waitForIdle(t, 5)
	before := internet.TCPPoolStatistics()
	beforeHandshakes := handshakes.Load()

	second, err := Dial(ctx, dest, streamSettings)
	if err != nil {
		t.Fatalf("second dial: %v", err)
	}
	second.Close()
	after := internet.TCPPoolStatistics()

	if after.Hits <= before.Hits {
		t.Fatalf("second dial did not hit the pool: hits %d -> %d", before.Hits, after.Hits)
	}
	if after.Dials != before.Dials {
		t.Fatalf("second dial opened new connections: dials %d -> %d", before.Dials, after.Dials)
	}
	if got := handshakes.Load(); got != beforeHandshakes+1 {
		t.Fatalf("second dial handshakes %d -> %d, want exactly one new handshake", beforeHandshakes, got)
	}
}

// waitForIdle blocks until the pool parks at least n connections.
func waitForIdle(t *testing.T, n int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if internet.TCPPoolStatistics().Idle >= n {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %d parked connections", n)
}
