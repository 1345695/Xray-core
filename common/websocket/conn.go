// Package websocket is a WebSocket client that looks like a browser, and a server for it.
package websocket

import (
	"bufio"
	"compress/flate"
	"context"
	"encoding/binary"
	"io"
	"math/bits"
	"math/rand/v2"
	"net"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/bytespool"
	"github.com/xtls/xray-core/common/errors"
)

const (
	opContinuation = 0
	opText         = 1
	opBinary       = 2
	opClose        = 8
	opPing         = 9
	opPong         = 10

	finBit  = 1 << 7
	rsv1Bit = 1 << 6 // the message is compressed
	maskBit = 1 << 7

	readBufferSize  = 16 << 10 // one TLS record, and what the caller reads into
	writeBufferSize = 32 << 10
	tlsRecordSize   = 16 << 10

	// A client keeps each upstream frame within one TLS record: a masked frame
	// with a 16-bit length header takes 8 bytes (FIN/opcode, length, mask key),
	// leaving 16376 bytes for its payload. A server may send frames of up to
	// 64 KiB, as Chrome cuts longer messages into frames.
	clientFrameSize = tlsRecordSize - 8
	serverFrameSize = 64 << 10
)

// Conn is a stream of bytes in the binary and text messages of a WebSocket connection.
type Conn struct {
	net.Conn
	reader   *bufio.Reader
	client   bool
	firefox  bool
	maxFrame int // header and payload of one write, aligned to the transport

	left uint64 // of the current frame
	fin  bool   // it is the last one of its message
	mask uint32

	compressed bool // the current message
	inflater   io.Reader
	window     []byte // what it gave last, at least 32 KiB of it

	writing   sync.Mutex
	closed    bool // for writing
	answering atomic.Bool
}

type handshaker interface {
	HandshakeContext(context.Context) error
}

func newConn(conn net.Conn, reader *bufio.Reader, client, firefox bool) *Conn {
	maxFrame := writeBufferSize
	if _, ok := conn.(handshaker); ok {
		// A TLS connection splits a write into records of at most 16 KiB.
		maxFrame = tlsRecordSize
	}
	return &Conn{Conn: conn, reader: reader, client: client, firefox: firefox, maxFrame: maxFrame}
}

// Read returns io.EOF after a close frame of a normal end.
func (c *Conn) Read(b []byte) (int, error) {
	for {
		if c.compressed {
			n, err := c.inflater.Read(b)
			c.window = append(c.window, b[:n]...)
			if len(c.window) > 64<<10 {
				c.window = append(c.window[:0], c.window[len(c.window)-32<<10:]...)
			}
			if err == io.EOF { // The message may go on after its final block
				_, err = io.Copy(io.Discard, message{c})
				c.compressed = false
			}
			if n > 0 || err != nil || len(b) == 0 {
				return n, err
			}
			continue
		}
		if c.left > 0 {
			return c.readPayload(b)
		}
		if err := c.nextFrame(); err != nil {
			return 0, err
		}
	}
}

func (c *Conn) readPayload(b []byte) (int, error) {
	want := int(min(uint64(len(b)), c.left))
	n := 0
	for n < want {
		m, err := c.reader.Read(b[n:want])
		c.mask = xor(b[n:n+m], c.mask)
		c.left -= uint64(m)
		n += m
		if err != nil {
			return n, unexpectedEOF(err)
		}
	}
	return n, nil
}

// unexpectedEOF is for a connection that ended without a close frame.
func unexpectedEOF(err error) error {
	if err == io.EOF {
		return io.ErrUnexpectedEOF
	}
	return err
}

// nextFrame reads the header of the next data frame, it answers the control frames before it.
func (c *Conn) nextFrame() error {
	for {
		h, err := c.reader.Peek(2)
		if err != nil {
			return unexpectedEOF(err)
		}
		n, size, masked := 2, uint64(h[1]&^maskBit), h[1]&maskBit != 0
		switch size {
		case 126:
			n = 4
		case 127:
			n = 10
		}
		if masked {
			n += 4
		}
		if h, err = c.reader.Peek(n); err != nil {
			return unexpectedEOF(err)
		}
		switch size {
		case 126:
			size = uint64(binary.BigEndian.Uint16(h[2:]))
		case 127:
			size = binary.BigEndian.Uint64(h[2:])
		}
		c.mask = 0
		if masked {
			c.mask = binary.LittleEndian.Uint32(h[n-4:])
		}
		first := h[0]
		c.reader.Discard(n)

		switch first & 0xf {
		case opText, opBinary:
			if c.compressed {
				return errors.New("new message inside a compressed one")
			}
			if c.client && first&rsv1Bit != 0 {
				if c.inflater == nil {
					c.inflater = flate.NewReader(nil)
				}
				c.inflater.(flate.Resetter).Reset(io.MultiReader(message{c}, strings.NewReader(messageEnd)), c.window)
				c.compressed = true
			}
			fallthrough
		case opContinuation:
			c.left, c.fin = size, first&finBit != 0
			return nil
		}
		if size > 125 {
			return errors.New("too long control frame")
		}
		payload := make([]byte, size)
		if _, err := io.ReadFull(c.reader, payload); err != nil {
			return unexpectedEOF(err)
		}
		xor(payload, c.mask)
		switch first & 0xf {
		case opPing:
			c.answer(opPong, payload)
		case opClose:
			c.answer(opClose, payload)
			if size >= 2 && binary.BigEndian.Uint16(payload) != 1000 {
				return errors.New("closed with ", binary.BigEndian.Uint16(payload))
			}
			return io.EOF
		}
	}
}

// answer doesn't block the reading: a write may wait until the peer reads, and the peer until we do.
// Only one is on its way, it's fine to skip a pong.
func (c *Conn) answer(op byte, payload []byte) {
	if c.answering.CompareAndSwap(false, true) {
		go func() {
			c.writeFrame(op, buf.MultiBuffer{buf.FromBytes(payload)}, len(payload))
			c.answering.Store(false)
		}()
	}
}

// messageEnd is what permessage-deflate cuts off from the end of a message, and an empty final block.
const messageEnd = "\x00\x00\xff\xff\x01\x00\x00\xff\xff"

// message reads the rest of a compressed message.
type message struct{ *Conn }

func (m message) Read(b []byte) (int, error) {
	for m.left == 0 {
		if m.fin {
			return 0, io.EOF
		}
		if err := m.nextFrame(); err != nil {
			return 0, unexpectedEOF(err)
		}
	}
	return m.readPayload(b)
}

// frameSize is the largest payload of one binary or text message: a client
// keeps its upstream frames within one TLS record (header included), a server
// may send up to 64 KiB.
func (c *Conn) frameSize() int {
	if c.client {
		return clientFrameSize
	}
	return serverFrameSize
}

// Write sends b in binary messages of at most the connection's frame size.
func (c *Conn) Write(b []byte) (int, error) {
	if len(b) == 0 {
		_, err := c.writeFrame(opBinary, buf.MultiBuffer{buf.FromBytes(b)}, 0)
		return 0, err
	}
	mb := buf.MultiBuffer{buf.FromBytes(b)}
	var err error
	for err == nil && !mb.IsEmpty() {
		mb, err = c.writeFrame(opBinary, mb, c.frameSize())
	}
	if err != nil {
		return 0, err
	}
	return len(b), nil
}

// WriteMultiBuffer sends mb in binary messages of at most the connection's
// frame size: one TLS record upstream for a client, 64 KiB for a server.
func (c *Conn) WriteMultiBuffer(mb buf.MultiBuffer) error {
	var err error
	for err == nil && !mb.IsEmpty() {
		mb, err = c.writeFrame(opBinary, mb, c.frameSize())
	}
	buf.ReleaseMulti(mb)
	return err
}

// WriteText sends b in text messages of at most the connection's frame size.
func (c *Conn) WriteText(b []byte) error {
	if len(b) == 0 {
		_, err := c.writeFrame(opText, buf.MultiBuffer{buf.FromBytes(b)}, 0)
		return err
	}
	mb := buf.MultiBuffer{buf.FromBytes(b)}
	var err error
	for err == nil && !mb.IsEmpty() {
		mb, err = c.writeFrame(opText, mb, c.frameSize())
	}
	return err
}

func (c *Conn) Ping() error {
	_, err := c.writeFrame(opPing, nil, 0)
	return err
}

// writeFrame sends up to size bytes of mb and returns the rest.
func (c *Conn) writeFrame(op byte, mb buf.MultiBuffer, size int) (buf.MultiBuffer, error) {
	b := bytespool.Alloc(writeBufferSize)
	defer bytespool.Free(b)
	size = min(size, int(mb.Len()))
	b[0] = finBit | op
	n := 2
	switch {
	case size < 126:
		b[1] = byte(size)
	case size < 1<<16:
		b[1] = 126
		binary.BigEndian.PutUint16(b[2:], uint16(size))
		n = 4
	default:
		b[1] = 127
		binary.BigEndian.PutUint64(b[2:], uint64(size))
		n = 10
	}
	var mask uint32
	if c.client {
		b[1] |= maskBit
		mask = rand.Uint32()
		binary.LittleEndian.PutUint32(b[n:], mask)
		n += 4
	}

	c.writing.Lock()
	defer c.writing.Unlock()
	if c.closed {
		return mb, io.ErrClosedPipe
	}
	c.closed = true // until all of it is written, nothing can follow a part of a frame

	if c.firefox && size > 1000 { // more than its kCopyBreak, the header has a TLS record of its own then
		if _, err := c.Conn.Write(b[:n]); err != nil {
			return mb, err
		}
		n = 0
	}
	limit := c.maxFrame
	if limit == 0 {
		limit = writeBufferSize
	}
	// Split the frame into equally sized writes: never leave a tiny tail that
	// would become its own TLS record or syscall.
	total := n + size
	chunks := (total + limit - 1) / limit
	base, extra := total/chunks, total%chunks
	for i := range chunks {
		chunk := base
		if i < extra {
			chunk++
		}
		payload := chunk - n
		if payload > 0 {
			var k int
			mb, k = buf.SplitBytes(mb, b[n:n+payload])
			mask = xor(b[n:n+k], mask)
			chunk = n + k
		}
		if _, err := c.Conn.Write(b[:chunk]); err != nil {
			return mb, err
		}
		n = 0
	}
	c.closed = op == opClose
	return mb, nil
}

// Close sends a close frame without a status, like browsers do.
func (c *Conn) Close() error {
	c.writeFrame(opClose, nil, 0)
	return c.Conn.Close()
}

// xor applies mask to b and returns the mask for the bytes after it.
func xor(b []byte, mask uint32) uint32 {
	if mask == 0 {
		return 0
	}
	m := uint64(mask)<<32 | uint64(mask)
	for len(b) >= 8 {
		binary.LittleEndian.PutUint64(b, binary.LittleEndian.Uint64(b)^m)
		b = b[8:]
	}
	for i := range b {
		b[i] ^= byte(mask)
		mask = bits.RotateLeft32(mask, -8)
	}
	return mask
}
