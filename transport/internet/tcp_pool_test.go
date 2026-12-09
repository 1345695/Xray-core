package internet

import (
	"context"
	"io"
	stdnet "net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/net"
)

// pipeDialer hands out net.Pipe connections so a test can decide exactly when
// a parked connection dies.
type pipeDialer struct {
	dials atomic.Int64

	mu      sync.Mutex
	clients []stdnet.Conn
	peers   []stdnet.Conn
}

func (d *pipeDialer) dial(context.Context) (stdnet.Conn, error) {
	d.dials.Add(1)
	client, peer := stdnet.Pipe()
	d.mu.Lock()
	d.clients = append(d.clients, client)
	d.peers = append(d.peers, peer)
	d.mu.Unlock()
	return client, nil
}

func (d *pipeDialer) known(conn stdnet.Conn) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, c := range d.clients {
		if c == conn {
			return true
		}
	}
	return false
}

func (d *pipeDialer) closePeers() {
	d.mu.Lock()
	peers := d.peers
	d.peers = nil
	d.mu.Unlock()
	for _, p := range peers {
		p.Close()
	}
}

func (d *pipeDialer) closeAll() {
	d.mu.Lock()
	all := append([]stdnet.Conn{}, d.clients...)
	all = append(all, d.peers...)
	d.clients = nil
	d.peers = nil
	d.mu.Unlock()
	for _, c := range all {
		c.Close()
	}
}

func newTestTCPPool() *tcpConnPool {
	return newTCPConnPool(tcpPoolConfig{
		size:        5,
		ttl:         time.Minute,
		maxKeys:     8,
		workers:     2,
		dialTimeout: time.Second,
	})
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(2 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

func TestTCPPoolPrewarmsAndReuses(t *testing.T) {
	p := newTestTCPPool()
	d := &pipeDialer{}
	defer d.closeAll()

	key := tcpPoolKey{dest: "example.com:443"}

	conn, err := p.acquire(context.Background(), key, d.dial, nil)
	if err != nil {
		t.Fatal(err)
	}
	if conn == nil {
		t.Fatal("first acquire returned no connection")
	}
	if got := d.dials.Load(); got != 1 {
		t.Fatalf("first acquire dialed %d times, want 1", got)
	}

	// The pool must top itself up to 5 parked connections without being asked.
	waitFor(t, "5 pre-dialed connections", func() bool {
		return p.counters.refills.Load() >= 5
	})
	if got := p.counters.hits.Load(); got != 0 {
		t.Fatalf("hits after first acquire = %d, want 0", got)
	}

	// The second request is served from the pool without a synchronous dial.
	second, err := p.acquire(context.Background(), key, d.dial, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := p.counters.hits.Load(); got != 1 {
		t.Fatalf("hits after second acquire = %d, want 1", got)
	}
	if got := p.counters.dials.Load(); got != 1 {
		t.Fatalf("synchronous dials after second acquire = %d, want 1", got)
	}
	if !d.known(second) {
		t.Fatal("second acquire returned a connection that was not pre-dialed")
	}

	// The connection taken from the pool is replenished in the background.
	waitFor(t, "refill after a hit", func() bool {
		return p.counters.refills.Load() >= 6
	})
}

func TestTCPPoolSkipsDeadConnections(t *testing.T) {
	p := newTestTCPPool()
	d := &pipeDialer{}
	defer d.closeAll()

	key := tcpPoolKey{dest: "example.com:443"}
	if _, err := p.acquire(context.Background(), key, d.dial, nil); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "5 pre-dialed connections", func() bool {
		return p.counters.refills.Load() >= 5
	})

	// The peer closes every parked connection: they must never be handed out.
	d.closePeers()
	time.Sleep(50 * time.Millisecond)

	conn, err := p.acquire(context.Background(), key, d.dial, nil)
	if err != nil {
		t.Fatal(err)
	}
	if conn == nil {
		t.Fatal("acquire returned no connection")
	}
	if got := p.counters.hits.Load(); got != 0 {
		t.Fatalf("hits = %d, want 0: a closed connection was reused", got)
	}
	if got := p.counters.dials.Load(); got != 2 {
		t.Fatalf("synchronous dials = %d, want 2", got)
	}
	if got := p.counters.expired.Load(); got < 5 {
		t.Fatalf("expired = %d, want at least 5 closed connections to be dropped", got)
	}
}

func TestTCPPoolDropsExpiredConnections(t *testing.T) {
	p := newTCPConnPool(tcpPoolConfig{
		size:        3,
		ttl:         30 * time.Millisecond,
		maxKeys:     4,
		workers:     1,
		dialTimeout: time.Second,
	})
	d := &pipeDialer{}
	defer d.closeAll()

	key := tcpPoolKey{dest: "example.com:443"}
	if _, err := p.acquire(context.Background(), key, d.dial, nil); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "3 pre-dialed connections", func() bool {
		return p.counters.refills.Load() >= 3
	})

	time.Sleep(80 * time.Millisecond)

	if _, err := p.acquire(context.Background(), key, d.dial, nil); err != nil {
		t.Fatal(err)
	}
	if got := p.counters.hits.Load(); got != 0 {
		t.Fatalf("hits = %d, want 0: an expired connection was reused", got)
	}
	if got := p.counters.dials.Load(); got != 2 {
		t.Fatalf("synchronous dials = %d, want 2", got)
	}
}

func TestTCPPoolDisabled(t *testing.T) {
	p := newTCPConnPool(tcpPoolConfig{
		size:        0,
		ttl:         time.Minute,
		maxKeys:     4,
		workers:     1,
		dialTimeout: time.Second,
	})
	d := &pipeDialer{}
	defer d.closeAll()

	key := tcpPoolKey{dest: "example.com:443"}
	for i := 0; i < 3; i++ {
		if _, err := p.acquire(context.Background(), key, d.dial, nil); err != nil {
			t.Fatal(err)
		}
	}
	if got := d.dials.Load(); got != 3 {
		t.Fatalf("dials = %d, want 3 with the pool disabled", got)
	}
	if got := p.counters.refills.Load(); got != 0 {
		t.Fatalf("refills = %d, want 0 with the pool disabled", got)
	}
}

func TestTCPPoolConcurrentAcquire(t *testing.T) {
	p := newTestTCPPool()
	d := &pipeDialer{}
	defer d.closeAll()

	key := tcpPoolKey{dest: "example.com:443"}

	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 8; j++ {
				conn, err := p.acquire(context.Background(), key, d.dial, nil)
				if err != nil {
					t.Error(err)
					return
				}
				conn.Close()
			}
		}()
	}
	wg.Wait()

	if got := p.counters.hits.Load() + p.counters.misses.Load(); got != 16*8 {
		t.Fatalf("served %d requests, want %d", got, 16*8)
	}
}

func TestTCPPoolKeyIncludesSocketOptions(t *testing.T) {
	base := sockoptKey(&SocketConfig{Mark: 1})
	if base == sockoptKey(&SocketConfig{Mark: 2}) {
		t.Fatal("socket mark is not part of the pool key")
	}
	if base == sockoptKey(&SocketConfig{Mark: 1, Interface: "eth0"}) {
		t.Fatal("interface is not part of the pool key")
	}
	if base != sockoptKey(&SocketConfig{Mark: 1}) {
		t.Fatal("identical socket options produced different pool keys")
	}
	if sockoptKey(nil) != "" {
		t.Fatal("nil socket options must produce an empty key")
	}
}

// TestTCPPoolLiveListener exercises the pool against a real TCP listener: the
// parked connections must be genuine sockets that a request can write through,
// and a hit must not open a new socket.
func TestTCPPoolLiveListener(t *testing.T) {
	listener, err := stdnet.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	var accepted atomic.Int64
	go func() {
		for {
			c, err := listener.Accept()
			if err != nil {
				return
			}
			accepted.Add(1)
			go func(c stdnet.Conn) {
				io.Copy(c, c)
				c.Close()
			}(c)
		}
	}()

	addr := listener.Addr().String()
	dialFn := func(ctx context.Context) (stdnet.Conn, error) {
		var d stdnet.Dialer
		return d.DialContext(ctx, "tcp", addr)
	}

	p := newTestTCPPool()
	defer p.shutdown()

	key := tcpPoolKey{dest: addr}

	conn, err := p.acquire(context.Background(), key, dialFn, nil)
	if err != nil {
		t.Fatal(err)
	}
	echo := func(c stdnet.Conn, want string) {
		t.Helper()
		if _, err := c.Write([]byte(want)); err != nil {
			t.Fatalf("write: %v", err)
		}
		buf := make([]byte, len(want))
		c.SetReadDeadline(time.Now().Add(2 * time.Second))
		if _, err := io.ReadFull(c, buf); err != nil {
			t.Fatalf("read: %v", err)
		}
		if string(buf) != want {
			t.Fatalf("echo = %q, want %q", buf, want)
		}
	}
	echo(conn, "ping")
	conn.Close()

	waitFor(t, "5 parked sockets", func() bool {
		return p.counters.refills.Load() >= 5
	})
	acceptedBefore := accepted.Load()

	reused, err := p.acquire(context.Background(), key, dialFn, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := p.counters.hits.Load(); got != 1 {
		t.Fatalf("hits = %d, want 1", got)
	}
	if got := accepted.Load(); got != acceptedBefore {
		t.Fatalf("reuse opened a new socket: accepted %d -> %d", acceptedBefore, got)
	}
	echo(reused, "pong")
	reused.Close()

	waitFor(t, "refill after a live hit", func() bool {
		return p.counters.refills.Load() >= 6
	})
}

// taggedConn marks a connection the warm handshake has already been applied to.
type taggedConn struct{ stdnet.Conn }

func TestTCPPoolWarmsPreDialedConnections(t *testing.T) {
	p := newTestTCPPool()
	d := &pipeDialer{}
	defer d.closeAll()

	var warmed atomic.Int64
	var mu sync.Mutex
	warmCount := make(map[stdnet.Conn]int)
	warm := &tcpWarmHandshake{key: "tls", warm: func(_ context.Context, conn stdnet.Conn) (stdnet.Conn, error) {
		warmed.Add(1)
		mu.Lock()
		warmCount[conn]++
		mu.Unlock()
		return &taggedConn{Conn: conn}, nil
	}}
	key := tcpPoolKey{dest: "example.com:443", warm: "tls"}

	conn, err := p.acquire(context.Background(), key, d.dial, warm)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := conn.(*taggedConn); !ok {
		t.Fatalf("dialed connection was not warmed: %T", conn)
	}

	// The parked connections must be warmed as well, not only the one the
	// caller receives.
	// One synchronous dial plus five pre-dials.
	waitFor(t, "6 warmed connections", func() bool {
		return warmed.Load() == 6
	})

	reused, err := p.acquire(context.Background(), key, d.dial, warm)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := reused.(*taggedConn); !ok {
		t.Fatalf("reused connection was not warmed: %T", reused)
	}
	if got := p.counters.hits.Load(); got != 1 {
		t.Fatalf("hits = %d, want 1", got)
	}
	mu.Lock()
	reusedWarmCount := warmCount[reused.(*taggedConn).Conn]
	mu.Unlock()
	if reusedWarmCount != 1 {
		t.Fatalf("reused connection was warmed %d times, want 1", reusedWarmCount)
	}
	reused.Close()

	// The hit triggers one more pre-dial, which must be warmed too.
	waitFor(t, "refill warmed after a hit", func() bool {
		return warmed.Load() == 7
	})
}

func TestTCPPoolWarmFailureDoesNotParkConnections(t *testing.T) {
	p := newTestTCPPool()
	d := &pipeDialer{}
	defer d.closeAll()

	warm := &tcpWarmHandshake{key: "tls", warm: func(context.Context, stdnet.Conn) (stdnet.Conn, error) {
		return nil, stdnet.ErrClosed
	}}
	key := tcpPoolKey{dest: "example.com:443", warm: "tls"}

	if _, err := p.acquire(context.Background(), key, d.dial, warm); err == nil {
		t.Fatal("acquire succeeded although the warm handshake failed")
	}
	entry := p.entry(key, d.dial, warm)
	if got := entry.idleCount(); got != 0 {
		t.Fatalf("a connection that failed its handshake was parked: idle = %d", got)
	}
}

func TestTCPPoolKeepsWarmKeysApart(t *testing.T) {
	p := newTestTCPPool()
	d := &pipeDialer{}
	defer d.closeAll()

	warmA := &tcpWarmHandshake{key: "a", warm: func(_ context.Context, conn stdnet.Conn) (stdnet.Conn, error) {
		return conn, nil
	}}
	warmB := &tcpWarmHandshake{key: "b", warm: func(_ context.Context, conn stdnet.Conn) (stdnet.Conn, error) {
		return conn, nil
	}}
	keyA := tcpPoolKey{dest: "example.com:443", warm: "a"}
	keyB := tcpPoolKey{dest: "example.com:443", warm: "b"}

	if _, err := p.acquire(context.Background(), keyA, d.dial, warmA); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "5 parked connections", func() bool {
		return p.counters.refills.Load() >= 5
	})
	if _, err := p.acquire(context.Background(), keyB, d.dial, warmB); err != nil {
		t.Fatal(err)
	}
	if got := p.counters.hits.Load(); got != 0 {
		t.Fatalf("a connection warmed under another key was handed out: hits = %d", got)
	}
}

func TestDialWithTCPPoolWarmsBypassPaths(t *testing.T) {
	d := &pipeDialer{}
	defer d.closeAll()

	var warmed atomic.Int64
	warm := &tcpWarmHandshake{key: "tls", warm: func(_ context.Context, conn stdnet.Conn) (stdnet.Conn, error) {
		warmed.Add(1)
		return &taggedConn{Conn: conn}, nil
	}}
	ctx := WithTCPPoolHandshake(context.Background(), "tls", warm.warm)
	// A dialer proxy keeps the connection out of the pool, but the caller still
	// needs the handshake applied to the connection it receives.
	sockopt := &SocketConfig{DialerProxy: "proxy"}
	conn, err := dialWithTCPPool(ctx, nil, net.TCPDestination(net.DomainAddress("example.com"), 443), sockopt, d.dial)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := conn.(*taggedConn); !ok {
		t.Fatalf("bypassed connection was not warmed: %T", conn)
	}
	if got := warmed.Load(); got != 1 {
		t.Fatalf("warmed = %d, want 1", got)
	}
}

func TestDialWithTCPPoolBypassSkipsPoolAndWarm(t *testing.T) {
	d := &pipeDialer{}
	defer d.closeAll()

	var warmed atomic.Int64
	warm := func(_ context.Context, conn stdnet.Conn) (stdnet.Conn, error) {
		warmed.Add(1)
		return &taggedConn{Conn: conn}, nil
	}
	ctx := WithTCPPoolHandshake(context.Background(), "tls", warm)
	ctx = withTCPPoolBypass(ctx)
	conn, err := dialWithTCPPool(ctx, nil, net.TCPDestination(net.DomainAddress("example.com"), 443), nil, d.dial)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, ok := conn.(*taggedConn); ok {
		t.Fatal("bypassed connection was warmed; the caller must warm the race winner itself")
	}
	if got := warmed.Load(); got != 0 {
		t.Fatalf("warmed = %d, want 0: the handshake would run twice on the race winner", got)
	}
	if got := d.dials.Load(); got != 1 {
		t.Fatalf("dials = %d, want 1", got)
	}
}
