package internet

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"google.golang.org/protobuf/proto"
)

// Warm TCP connection pool
// ========================
//
// Every outbound TCP dial to a given (source address, destination, socket
// options) tuple asks this pool for an already established connection first.
// A hit is handed out immediately, a miss dials as usual, and in both cases
// the pool tops itself back up in the background so that the next request
// finds a ready connection instead of paying the TCP handshake again.
//
// A parked connection is watched by a small goroutine blocked on a one byte
// read: if the peer closes it (or sends unsolicited data) while it is idle,
// the connection is dropped and replaced instead of being handed to a
// request.
//
// The pool is never used for UDP, for dialerProxy connections (those are not
// raw TCP connections) or when it is disabled.
//
// Tuning (environment variables):
//
//	XRAY_TCP_POOL_SIZE          idle connections kept per destination, default 5, 0 disables
//	XRAY_TCP_POOL_TTL           maximum idle age of a parked connection, default 20s
//	XRAY_TCP_POOL_MAX_KEYS      maximum number of destinations tracked, default 32
//	XRAY_TCP_POOL_WORKERS       background dialers used for refilling, default 4
//	XRAY_TCP_POOL_DIAL_TIMEOUT  timeout of a single background pre-dial, default 10s

const (
	defaultTCPPoolSize        = 5
	defaultTCPPoolTTL         = 20 * time.Second
	defaultTCPPoolMaxKeys     = 32
	defaultTCPPoolWorkers     = 4
	defaultTCPPoolDialTimeout = 10 * time.Second

	// tcpPoolTakeTimeout bounds how long a request waits for a parked
	// connection's watchdog to give up the connection. A watchdog that does
	// not react means the connection cannot be inspected safely, so it is
	// dropped rather than blocking the request.
	tcpPoolTakeTimeout = 250 * time.Millisecond

	// tcpPoolMinBackoff is the delay before retrying a failed pre-dial; it
	// doubles on every consecutive failure.
	tcpPoolMinBackoff = 200 * time.Millisecond
)

type tcpPoolConfig struct {
	size        int
	ttl         time.Duration
	maxKeys     int
	workers     int
	dialTimeout time.Duration
}

func loadTCPPoolConfig() tcpPoolConfig {
	cfg := tcpPoolConfig{
		size:        envInt("XRAY_TCP_POOL_SIZE", defaultTCPPoolSize),
		ttl:         envDuration("XRAY_TCP_POOL_TTL", defaultTCPPoolTTL),
		maxKeys:     envInt("XRAY_TCP_POOL_MAX_KEYS", defaultTCPPoolMaxKeys),
		workers:     envInt("XRAY_TCP_POOL_WORKERS", defaultTCPPoolWorkers),
		dialTimeout: envDuration("XRAY_TCP_POOL_DIAL_TIMEOUT", defaultTCPPoolDialTimeout),
	}
	if cfg.size < 0 {
		cfg.size = 0
	}
	if cfg.ttl <= 0 {
		cfg.ttl = defaultTCPPoolTTL
	}
	if cfg.maxKeys < 1 {
		cfg.maxKeys = 1
	}
	if cfg.workers < 1 {
		cfg.workers = 1
	}
	if cfg.dialTimeout <= 0 {
		cfg.dialTimeout = defaultTCPPoolDialTimeout
	}
	// A pool keeps sockets open in the background, which would race with unit
	// tests that swap the global socket controllers or count accepted
	// connections. Tests that exercise the pool build their own instance.
	if cfg.size > 0 && runningInTests() && strings.TrimSpace(os.Getenv("XRAY_TCP_POOL_SIZE")) == "" {
		cfg.size = 0
	}
	return cfg
}

// runningInTests reports whether this process is a Go test binary.
func runningInTests() bool {
	for _, arg := range os.Args[1:] {
		if strings.HasPrefix(arg, "-test.") || strings.HasPrefix(arg, "--test.") {
			return true
		}
	}
	return false
}

func envInt(name string, def int) int {
	raw := strings.TrimSpace(os.Getenv(name))
	if raw == "" {
		return def
	}
	v, err := strconv.Atoi(raw)
	if err != nil {
		return def
	}
	return v
}

func envDuration(name string, def time.Duration) time.Duration {
	raw := strings.TrimSpace(os.Getenv(name))
	if raw == "" {
		return def
	}
	if v, err := time.ParseDuration(raw); err == nil {
		return v
	}
	if secs, err := strconv.Atoi(raw); err == nil {
		return time.Duration(secs) * time.Second
	}
	return def
}

// tcpPoolKey identifies the socket a connection belongs to. Connections are
// only ever shared inside one key: the source address, the destination and
// every socket option (mark, interface, congestion control, MPTCP, custom
// sockopts, ...) change the socket that was pre-dialed.
type tcpPoolKey struct {
	src     string
	dest    string
	sockopt string
	// warm identifies the handshake that was completed on the parked
	// connections (a TLS configuration, for example), so that connections
	// warmed differently are never handed out to each other.
	warm string
}

func tcpPoolKeyOf(src net.Address, dest net.Destination, sockopt *SocketConfig, warmKey string) tcpPoolKey {
	return tcpPoolKey{
		src:     addressKey(src),
		dest:    dest.NetAddr(),
		sockopt: sockoptKey(sockopt),
		warm:    warmKey,
	}
}

func addressKey(addr net.Address) string {
	if addr == nil {
		return ""
	}
	return addr.String()
}

func sockoptKey(sockopt *SocketConfig) string {
	if sockopt == nil {
		return ""
	}
	raw, err := proto.MarshalOptions{Deterministic: true}.Marshal(sockopt)
	if err != nil {
		// Cannot fingerprint the message: fall back to the instance identity,
		// which still keeps different configurations apart.
		return fmt.Sprintf("ptr:%p", sockopt)
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:8])
}

// tcpPooledConn is an established but unused connection parked in the pool.
type tcpPooledConn struct {
	conn    net.Conn
	created time.Time

	// verdict receives the watchdog result once it stopped reading: nil means
	// the connection is still open and silent, anything else means it must not
	// be handed out.
	verdict chan error
}

func newTCPPooledConn(conn net.Conn, now time.Time) *tcpPooledConn {
	pc := &tcpPooledConn{
		conn:    conn,
		created: now,
		verdict: make(chan error, 1),
	}
	go pc.watch()
	return pc
}

// watch blocks on the connection so that a peer close (FIN/RST) or an
// unsolicited server greeting is noticed while the connection is idle.
func (pc *tcpPooledConn) watch() {
	var probe [1]byte
	n, err := pc.conn.Read(probe[:])
	switch {
	case n > 0:
		err = errors.New("unexpected data on idle connection")
	case err == nil:
		err = errors.New("connection closed")
	default:
		if te, ok := err.(interface{ Timeout() bool }); ok && te.Timeout() {
			// Interrupted by take(): the connection is still open and silent.
			err = nil
		}
	}
	pc.verdict <- err
}

// take stops the watchdog and reports whether the connection can be used.
func (pc *tcpPooledConn) take() bool {
	// Interrupt the blocked watchdog read. A verdict that was already
	// delivered is returned immediately, so the common case costs one poller
	// wakeup and no timer.
	_ = pc.conn.SetReadDeadline(time.Now())

	var err error
	select {
	case err = <-pc.verdict:
	case <-time.After(tcpPoolTakeTimeout):
		// The watchdog does not honour deadlines: the connection cannot be
		// inspected without risking a stolen first read, so drop it.
		pc.conn.Close()
		<-pc.verdict
		return false
	}
	_ = pc.conn.SetReadDeadline(time.Time{})

	if err != nil {
		pc.conn.Close()
		return false
	}
	return true
}

type tcpPoolPopResult int

const (
	tcpPoolEmpty tcpPoolPopResult = iota
	tcpPoolDead
	tcpPoolHit
)

type tcpPoolEntry struct {
	key  tcpPoolKey
	dial func(context.Context) (net.Conn, error)
	warm *tcpWarmHandshake

	mu        sync.Mutex
	idle      []*tcpPooledConn
	refilling bool
	closed    bool

	failures    int       // consecutive pre-dial failures
	nextAttempt time.Time // earliest time for the next pre-dial

	lastUsed time.Time // guarded by tcpConnPool.mu
}

func (e *tcpPoolEntry) idleCount() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return len(e.idle)
}

// pop returns the freshest parked connection. Expired or dead connections are
// closed and reported so the caller can try the next one.
func (e *tcpPoolEntry) pop(ttl time.Duration, now time.Time) (net.Conn, tcpPoolPopResult) {
	e.mu.Lock()
	if len(e.idle) == 0 {
		e.mu.Unlock()
		return nil, tcpPoolEmpty
	}
	last := len(e.idle) - 1
	pc := e.idle[last]
	e.idle[last] = nil
	e.idle = e.idle[:last]
	e.mu.Unlock()

	if now.Sub(pc.created) > ttl {
		pc.conn.Close()
		return nil, tcpPoolDead
	}
	if !pc.take() {
		return nil, tcpPoolDead
	}
	return pc.conn, tcpPoolHit
}

// closeIdle drops every parked connection and prevents further refills.
func (e *tcpPoolEntry) closeIdle() {
	e.mu.Lock()
	idle := e.idle
	e.idle = nil
	e.closed = true
	e.mu.Unlock()
	for _, pc := range idle {
		pc.conn.Close()
	}
}

type tcpPoolCounters struct {
	hits    atomic.Uint64
	misses  atomic.Uint64
	dials   atomic.Uint64
	refills atomic.Uint64
	expired atomic.Uint64
}

type tcpConnPool struct {
	cfg tcpPoolConfig

	mu      sync.Mutex
	entries map[tcpPoolKey]*tcpPoolEntry

	refillCh  chan *tcpPoolEntry
	startOnce sync.Once
	stop      chan struct{}
	stopOnce  sync.Once
	counters  tcpPoolCounters
}

func newTCPConnPool(cfg tcpPoolConfig) *tcpConnPool {
	return &tcpConnPool{
		cfg:      cfg,
		entries:  make(map[tcpPoolKey]*tcpPoolEntry),
		refillCh: make(chan *tcpPoolEntry, 256),
		stop:     make(chan struct{}),
	}
}

// shutdown closes every parked connection and stops the background workers.
// The pool must not be used afterwards.
func (p *tcpConnPool) shutdown() {
	if p == nil {
		return
	}
	p.stopOnce.Do(func() {
		close(p.stop)
	})
	p.mu.Lock()
	entries := p.entries
	p.entries = make(map[tcpPoolKey]*tcpPoolEntry)
	p.mu.Unlock()
	for _, e := range entries {
		e.closeIdle()
	}
}

// tcpPool is the process wide warm pool used by the system dialer. It is built
// on first use so that its configuration is read after start-up.
var (
	tcpPool     *tcpConnPool
	tcpPoolOnce sync.Once
)

func defaultTCPPool() *tcpConnPool {
	tcpPoolOnce.Do(func() {
		tcpPool = newTCPConnPool(loadTCPPoolConfig())
	})
	return tcpPool
}

// tcpWarmHandshake is an optional handshake run on every connection the pool
// builds, so that a parked connection is already usable by the transport that
// asked for it (TLS, for example). The warm function owns the connection it is
// given: on failure it must close it and return nil.
type tcpWarmHandshake struct {
	key  string
	warm func(context.Context, net.Conn) (net.Conn, error)
}

type tcpWarmHandshakeCtxKey struct{}

// WithTCPPoolHandshake makes the warm pool finish warm on every connection it
// establishes for this dial, including the ones it pre-dials, and keeps those
// connections apart from connections warmed with a different key.
func WithTCPPoolHandshake(ctx context.Context, key string, warm func(context.Context, net.Conn) (net.Conn, error)) context.Context {
	if warm == nil {
		return ctx
	}
	return context.WithValue(ctx, tcpWarmHandshakeCtxKey{}, &tcpWarmHandshake{key: key, warm: warm})
}

func tcpWarmHandshakeFromContext(ctx context.Context) *tcpWarmHandshake {
	w, _ := ctx.Value(tcpWarmHandshakeCtxKey{}).(*tcpWarmHandshake)
	return w
}

func tcpWarmKeyOf(w *tcpWarmHandshake) string {
	if w == nil {
		return ""
	}
	return w.key
}

type tcpPoolBypassCtxKey struct{}

// withTCPPoolBypass makes TCP dials made with ctx skip the warm pool
// completely: no parked connection is taken and no handshake is run. The
// Happy Eyeballs race uses it so that only the winning connection is warmed,
// exactly once, after the race is decided.
func withTCPPoolBypass(ctx context.Context) context.Context {
	return context.WithValue(ctx, tcpPoolBypassCtxKey{}, true)
}

func tcpPoolBypassFromContext(ctx context.Context) bool {
	bypass, _ := ctx.Value(tcpPoolBypassCtxKey{}).(bool)
	return bypass
}

// runWarm applies the handshake and reports the connection to use.
func runWarm(ctx context.Context, w *tcpWarmHandshake, conn net.Conn) (net.Conn, error) {
	if w == nil || w.warm == nil {
		return conn, nil
	}
	return w.warm(ctx, conn)
}

// dialWithTCPPool returns a TCP connection to dest, preferring an already
// established one from the warm pool.
func dialWithTCPPool(ctx context.Context, src net.Address, dest net.Destination, sockopt *SocketConfig, dialFn func(context.Context) (net.Conn, error)) (net.Conn, error) {
	if tcpPoolBypassFromContext(ctx) {
		return dialFn(ctx)
	}
	warm := tcpWarmHandshakeFromContext(ctx)
	pool := defaultTCPPool()
	if pool == nil || dest.Network != net.Network_TCP || (sockopt != nil && len(sockopt.DialerProxy) > 0) {
		conn, err := dialFn(ctx)
		if err != nil {
			return nil, err
		}
		// The caller asked for a warm connection even though the pool does not
		// hold it; hand out a usable one either way.
		return runWarm(ctx, warm, conn)
	}
	return pool.acquire(ctx, tcpPoolKeyOf(src, dest, sockopt, tcpWarmKeyOf(warm)), dialFn, warm)
}

// acquire hands out a parked connection or dials a fresh one, and makes sure
// the pool is replenished in the background either way.
func (p *tcpConnPool) acquire(ctx context.Context, key tcpPoolKey, dialFn func(context.Context) (net.Conn, error), warm *tcpWarmHandshake) (net.Conn, error) {
	if p == nil || p.cfg.size <= 0 {
		conn, err := dialFn(ctx)
		if err != nil {
			return nil, err
		}
		return runWarm(ctx, warm, conn)
	}
	select {
	case <-p.stop:
		conn, err := dialFn(ctx)
		if err != nil {
			return nil, err
		}
		return runWarm(ctx, warm, conn)
	default:
	}

	entry := p.entry(key, dialFn, warm)
	// A parked connection may turn out to be dead; try the next one instead of
	// dialing, but never scan more than the pool can hold.
	for tries := 0; tries <= p.cfg.size; tries++ {
		conn, result := entry.pop(p.cfg.ttl, time.Now())
		if result == tcpPoolHit {
			p.counters.hits.Add(1)
			p.touch(entry)
			p.requestRefill(entry)
			errors.LogDebug(ctx, "tcp pool: reuse pre-dialed connection to "+key.dest)
			return conn, nil
		}
		if result == tcpPoolEmpty {
			break
		}
		p.counters.expired.Add(1)
	}

	p.counters.misses.Add(1)
	p.requestRefill(entry)
	conn, err := dialFn(ctx)
	if err != nil {
		return nil, err
	}
	p.counters.dials.Add(1)
	// A warm connection that fails its handshake is a dial failure: the caller
	// must not receive the raw connection.
	return runWarm(ctx, warm, conn)
}

func (p *tcpConnPool) entry(key tcpPoolKey, dialFn func(context.Context) (net.Conn, error), warm *tcpWarmHandshake) *tcpPoolEntry {
	now := time.Now()
	p.mu.Lock()
	defer p.mu.Unlock()

	if e, found := p.entries[key]; found {
		e.lastUsed = now
		e.mu.Lock()
		e.dial = dialFn
		e.warm = warm
		e.mu.Unlock()
		return e
	}
	if len(p.entries) >= p.cfg.maxKeys {
		p.evictLocked()
	}
	e := &tcpPoolEntry{key: key, dial: dialFn, warm: warm, lastUsed: now}
	p.entries[key] = e
	return e
}

// evictLocked drops the least recently used entry. The caller must hold p.mu.
func (p *tcpConnPool) evictLocked() {
	var oldest *tcpPoolEntry
	var oldestKey tcpPoolKey
	for key, e := range p.entries {
		if oldest == nil || e.lastUsed.Before(oldest.lastUsed) {
			oldest, oldestKey = e, key
		}
	}
	if oldest == nil {
		return
	}
	delete(p.entries, oldestKey)
	oldest.closeIdle()
}

func (p *tcpConnPool) touch(e *tcpPoolEntry) {
	p.mu.Lock()
	e.lastUsed = time.Now()
	p.mu.Unlock()
}

func (p *tcpConnPool) start() {
	p.startOnce.Do(func() {
		for i := 0; i < p.cfg.workers; i++ {
			go p.refillWorker()
		}
		go p.sweeper()
	})
}

// requestRefill asks a background worker to top the entry back up to the
// configured size. Requests never wait for it.
func (p *tcpConnPool) requestRefill(e *tcpPoolEntry) {
	if p.cfg.size <= 0 {
		return
	}
	p.start()

	e.mu.Lock()
	if e.refilling || e.closed || len(e.idle) >= p.cfg.size {
		e.mu.Unlock()
		return
	}
	e.refilling = true
	e.mu.Unlock()

	select {
	case p.refillCh <- e:
	default:
		// Refill queue is saturated; give the slot back so a later request can
		// retry instead of the entry staying stuck in "refilling".
		e.mu.Lock()
		e.refilling = false
		e.mu.Unlock()
	}
}

func (p *tcpConnPool) refillWorker() {
	for {
		select {
		case <-p.stop:
			return
		case e := <-p.refillCh:
			p.refill(e)
		}
	}
}

func (p *tcpConnPool) refill(e *tcpPoolEntry) {
	ctx := context.Background()
	for {
		e.mu.Lock()
		if e.closed || len(e.idle) >= p.cfg.size || time.Now().Before(e.nextAttempt) {
			e.refilling = false
			e.mu.Unlock()
			return
		}
		dialFn := e.dial
		warm := e.warm
		e.mu.Unlock()

		if dialFn == nil {
			e.mu.Lock()
			e.refilling = false
			e.mu.Unlock()
			return
		}

		dialCtx, cancel := context.WithTimeout(ctx, p.cfg.dialTimeout)
		conn, err := dialFn(dialCtx)
		if err == nil {
			// The handshake runs before the deadline is released so that the
			// parked connection is already usable by the transport.
			conn, err = runWarm(dialCtx, warm, conn)
		}
		cancel()
		if err != nil {
			errors.LogDebug(ctx, "tcp pool: pre-dial to "+e.key.dest+" failed: "+err.Error())
			e.mu.Lock()
			// Back off so an unreachable destination is not dialed again on
			// every request.
			e.failures++
			e.nextAttempt = time.Now().Add(p.backoff(e.failures))
			e.refilling = false
			e.mu.Unlock()
			return
		}
		p.counters.refills.Add(1)

		e.mu.Lock()
		if e.closed || len(e.idle) >= p.cfg.size {
			e.refilling = false
			e.mu.Unlock()
			conn.Close()
			return
		}
		e.failures = 0
		e.nextAttempt = time.Time{}
		e.idle = append(e.idle, newTCPPooledConn(conn, time.Now()))
		e.mu.Unlock()
	}
}

// backoff returns how long to wait before pre-dialing again after consecutive
// failures, doubling up to the connection ttl.
func (p *tcpConnPool) backoff(failures int) time.Duration {
	wait := tcpPoolMinBackoff << uint(min(failures-1, 8))
	if wait <= 0 || wait > p.cfg.ttl {
		wait = p.cfg.ttl
	}
	return wait
}

func (p *tcpConnPool) sweeper() {
	interval := p.cfg.ttl / 4
	if interval < time.Second {
		interval = time.Second
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-p.stop:
			return
		case now := <-ticker.C:
			p.sweep(now)
		}
	}
}

// sweep closes parked connections that stayed idle for too long and forgets
// destinations that are no longer in use.
func (p *tcpConnPool) sweep(now time.Time) {
	var expired []net.Conn

	p.mu.Lock()
	for key, e := range p.entries {
		e.mu.Lock()
		kept := e.idle[:0]
		for _, pc := range e.idle {
			if now.Sub(pc.created) > p.cfg.ttl {
				expired = append(expired, pc.conn)
				continue
			}
			kept = append(kept, pc)
		}
		e.idle = kept
		empty := len(kept) == 0
		idleFor := now.Sub(e.lastUsed)
		e.mu.Unlock()

		if empty && idleFor > p.cfg.ttl {
			delete(p.entries, key)
			e.mu.Lock()
			e.closed = true
			e.mu.Unlock()
		}
	}
	p.mu.Unlock()

	for _, conn := range expired {
		conn.Close()
		p.counters.expired.Add(1)
	}
}

// TCPPoolStats is a snapshot of the warm TCP connection pool.
type TCPPoolStats struct {
	// Hits is the number of requests served by a pre-established connection.
	Hits uint64
	// Misses is the number of requests that had to dial synchronously.
	Misses uint64
	// Dials is the number of synchronous dials performed for requests.
	Dials uint64
	// Refills is the number of connections established in the background.
	Refills uint64
	// Expired is the number of pre-established connections dropped unused.
	Expired uint64
	// Idle is the number of connections currently parked in the pool.
	Idle int
	// Destinations is the number of destinations currently tracked.
	Destinations int
	// Size is the number of connections kept per destination, or 0 when the
	// pool is disabled.
	Size int
}

// TCPPoolStatistics returns a snapshot of the warm TCP connection pool.
//
// xray:api:beta
func TCPPoolStatistics() TCPPoolStats {
	p := defaultTCPPool()
	if p == nil {
		return TCPPoolStats{}
	}
	stats := TCPPoolStats{
		Hits:    p.counters.hits.Load(),
		Misses:  p.counters.misses.Load(),
		Dials:   p.counters.dials.Load(),
		Refills: p.counters.refills.Load(),
		Expired: p.counters.expired.Load(),
		Size:    p.cfg.size,
	}
	p.mu.Lock()
	stats.Destinations = len(p.entries)
	for _, e := range p.entries {
		stats.Idle += e.idleCount()
	}
	p.mu.Unlock()
	return stats
}
