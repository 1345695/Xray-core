package websocket_test

import (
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
	"net"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"github.com/xtls/xray-core/common"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/stat"
	itls "github.com/xtls/xray-core/transport/internet/tls"
	. "github.com/xtls/xray-core/transport/internet/websocket"
)

func selfSignedCert(t *testing.T) (tls.Certificate, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	common.Must(err)
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "localhost"},
		DNSNames:              []string{"localhost"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	common.Must(err)
	sum := sha256.Sum256(der)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, sum[:]
}

// startTLSWSServer serves a WebSocket echo endpoint over TLS and counts the
// TLS handshakes it completes.
func startTLSWSServer(t *testing.T, handshakes *atomic.Int64) (xnet.Port, []byte, func()) {
	t.Helper()
	cert, pin := selfSignedCert(t)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	common.Must(err)

	upgrader := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
	mux := http.NewServeMux()
	mux.HandleFunc("/wss", func(w http.ResponseWriter, r *http.Request) {
		c, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer c.Close()
		for {
			mt, msg, err := c.ReadMessage()
			if err != nil {
				return
			}
			if err := c.WriteMessage(mt, msg); err != nil {
				return
			}
		}
	})
	server := &http.Server{Handler: mux}
	tlsConfig := &tls.Config{
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			handshakes.Add(1)
			return &cert, nil
		},
	}
	go server.Serve(tls.NewListener(listener, tlsConfig))

	port := xnet.Port(listener.Addr().(*net.TCPAddr).Port)
	return port, pin, func() { server.Close() }
}

func wssStreamSettings(pin []byte) *internet.MemoryStreamConfig {
	return &internet.MemoryStreamConfig{
		ProtocolName:     "websocket",
		ProtocolSettings: &Config{Path: "wss"},
		SecurityType:     "tls",
		SecuritySettings: &itls.Config{
			ServerName:           "localhost",
			PinnedPeerCertSha256: [][]byte{pin},
		},
	}
}

func echoWSS(t *testing.T, conn stat.Connection) {
	t.Helper()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	common.Must2(conn.Write([]byte("ping")))
	var b [4]byte
	if _, err := io.ReadFull(conn, b[:]); err != nil {
		t.Fatalf("read: %v", err)
	}
	if string(b[:]) != "ping" {
		t.Fatalf("echo = %q, want %q", b[:], "ping")
	}
}

func waitForStats(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

// TestWSSReusesPooledTCPConnection checks that a wss dial obtains its socket
// from the pool of pre-dialed TCP connections, while the TLS handshake and the
// HTTP upgrade still run per request.
func TestWSSReusesPooledTCPConnection(t *testing.T) {
	t.Setenv("XRAY_TCP_POOL_SIZE", "5")
	if internet.TCPPoolStatistics().Size == 0 {
		t.Skip("warm pool is disabled in tests")
	}

	var handshakes atomic.Int64
	port, pin, stop := startTLSWSServer(t, &handshakes)
	defer stop()

	dest := xnet.TCPDestination(xnet.DomainAddress("localhost"), port)
	streamSettings := wssStreamSettings(pin)

	first, err := Dial(context.Background(), dest, streamSettings)
	if err != nil {
		t.Fatalf("first dial: %v", err)
	}
	echoWSS(t, first)
	first.Close()

	waitForStats(t, "pre-dialed TCP connections", func() bool {
		return internet.TCPPoolStatistics().Idle >= 5
	})

	before := internet.TCPPoolStatistics()
	beforeHandshakes := handshakes.Load()
	second, err := Dial(context.Background(), dest, streamSettings)
	if err != nil {
		t.Fatalf("second dial: %v", err)
	}
	echoWSS(t, second)
	second.Close()

	after := internet.TCPPoolStatistics()
	if after.Hits != before.Hits+1 {
		t.Fatalf("second dial did not reuse a pooled connection: hits %d -> %d", before.Hits, after.Hits)
	}
	if after.Dials != before.Dials {
		t.Fatalf("second dial opened a new socket: dials %d -> %d", before.Dials, after.Dials)
	}
	if got := handshakes.Load(); got != beforeHandshakes+1 {
		t.Fatalf("second dial handshakes %d -> %d, want exactly one new handshake", beforeHandshakes, got)
	}
}
