// Package sshagent is sbox's host-side SSH agent filter: a Unix-socket
// proxy that gives the sandbox a private, protocol-filtered view of the
// host's real agent. --ssh-agent mounts its listener read-only at
// /run/ssh-agent.sock ($SSH_AUTH_SOCK preset), so sandboxed clients
// speak the standard agent wire protocol (RFC 9987 plus OpenSSH's
// PROTOCOL.agent extensions) to this proxy, and only the operations the
// policy allows reach the host agent. The real host agent path is known
// to the proxy alone, never mounted into the sandbox.
//
// Filtering model (default-deny):
//
//   - Forwarded verbatim: SSH_AGENTC_REQUEST_IDENTITIES (listing),
//     SSH_AGENTC_SIGN_REQUEST (signing, after the signing policy below)
//     and the session-bind@openssh.com extension. OpenSSH binds an agent
//     connection to a session (host key, session id, hostkey signature);
//     the HOST agent verifies that binding and later checks per-key
//     destination constraints against it, so the proxy forwards the
//     frame after validating its shape and lets the agent decide.
//   - Answered locally with SSH_AGENT_FAILURE: every other request type
//     and extension — add/remove identity, remove-all, lock/unlock,
//     smartcard and provider management. The sandbox cannot mutate the
//     shared agent's keyring or lock it (ssh-add -D/-x fail loudly).
//   - One signing slot per proxy, i.e. per sandbox: a second complete,
//     well-formed sign request while the first is waiting for approval,
//     committed to the host agent (a hardware-token touch may still be
//     pending) or finishing a canceled approval's cleanup fails
//     immediately — no queuing, no retry. A collision cancels a pending
//     approval dialog (both requests fail); a late helper success is
//     discarded. Listing and session binding never contend for the slot,
//     and malformed requests are refused locally without cancelling a
//     valid pending approval.
//   - With confirmation enabled (see confirm.go), a signature is
//     committed to the host agent only after the host askpass helper
//     approves it AND the request is still the one awaiting approval,
//     its client still connected and the proxy still live: denial,
//     helper failure, timeout (DefaultConfirmTimeout bounds an
//     unattended dialog — the signing slot must not be held forever),
//     client disconnect or launcher exit leaves it unsigned. The
//     commit happens under the same mutex as the approval check — the
//     disconnect and shutdown MARKERS precede the approval's
//     cancellation, so the gate re-checks them and a helper succeeding
//     inside that window commits nothing — before the first upstream
//     byte, and the helper is resolved to an ABSOLUTE
//     host path at startup: it later runs with $WORK as its working
//     directory, where a relative path would select a different,
//     sandbox-plantable executable.
//   - Each client connection owns ONE upstream connection, dialed on
//     first use and preserved for the client's lifetime (OpenSSH records
//     session bindings per connection, so a bound connection must keep
//     using the upstream its binding was verified on). A broken upstream
//     closes the client connection: the session ends, and a new client
//     gets a fresh upstream. Exchanges reach the upstream in ARRIVAL
//     order: every frame that can reach the upstream joins a chain and
//     waits for its predecessor — at exchange-mutex acquisition when it
//     goes upstream, and before passing its own baton on when it does
//     not (a denied or canceled sign still consumes its place in the
//     order) — so a sign can never overtake its connection's
//     session-bind, nor a listing an earlier binding (destination
//     constraints would fail).
//
// Framing is bounded in both directions: the length prefix is read and
// validated before any allocation, field lengths and trailing bytes are
// checked, and invalid framing closes the connection without answering.
// Open clients, in-flight requests per client and frame sizes are all
// bounded (per-stage request budgets; a client pipelining past them
// blocks in its own socket write — kernel backpressure). A disconnect
// is noticed the MOMENT it happens, even with the whole pipeline
// wedged behind a pending approval: the session's reader never parks
// mid-read, and an epoll hangup watcher reports peer closure while
// unread data is still queued — which a read cannot. A watcher that
// cannot be established, or that fails while monitoring, ends the
// session: never continue without disconnect detection. The approval
// the departed client was waiting on is canceled, and its signature
// stays unsigned — the disconnect is MARKED (goneCh) before the
// approval is canceled, so the commit gate re-checks the holder under
// the signing mutex and a helper succeeding inside that window
// commits nothing. A client that never reads cannot wedge shutdown
// either:
// the dispatcher's response-queue admission watches a session teardown
// signal (channel sends cannot be unblocked by closing sockets).
// Diagnostics are decoupled from their sink (queued, dropped when it
// backs up), so a blocked stderr never gates requests or exit. Key
// blobs are attacker-controlled: logs carry only SHA256 fingerprints,
// never blob bytes.
package sshagent

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// Agent protocol message types (RFC 9987; OpenSSH PROTOCOL.agent for
// the extension numbers). Only these are named — everything else is
// denied by the default branch.
const (
	msgFailure           = 5
	msgSuccess           = 6
	cmdRequestIdentities = 11
	cmdSignRequest       = 13
	cmdExtension         = 27
)

// sessionBindName is the only extension forwarded upstream (OpenSSH's
// per-connection session binding; see the package comment).
const sessionBindName = "session-bind@openssh.com"

// Connection and frame budgets: a sandboxed client is untrusted, so the
// launcher's memory is never entrusted to it. Client requests are tiny
// (listing and sign requests are a few hundred bytes; 256 KiB is three
// orders of magnitude of headroom); upstream responses carry the real
// agent's identity list, so they get a larger bound.
const (
	DefaultMaxClientFrame   = 256 << 10 // bytes, client -> proxy
	DefaultMaxUpstreamFrame = 1 << 20   // bytes, proxy <- upstream
	DefaultMaxClients       = 32
	// maxInFlight bounds outstanding requests per client in BOTH
	// stages: whole frames read but not yet dispatched, and response
	// promises queued but not yet written. A client pipelining past
	// both simply blocks in its own socket write.
	maxInFlight = 8
	dialTimeout = 5 * time.Second
	// hangupPollInterval paces the epoll hangup watcher's wait between
	// doneCh checks (epoll cannot be combined with channel selects).
	hangupPollInterval = 250 * time.Millisecond
)

// Accept-retry pacing (mirrors internal/sandbox/forward.go): transient
// accept failures back off instead of killing the listener.
const (
	acceptBackoff    = 25 * time.Millisecond
	acceptMaxBackoff = time.Second
)

// Config configures one proxy instance.
type Config struct {
	// Upstream is the real host agent's Unix socket path. It is never
	// exposed to the sandbox — only this proxy dials it.
	Upstream string
	// Confirm, when non-nil, adds one host askpass approval per
	// signature before it is committed to the host agent. Its Timeout
	// is normalized to DefaultConfirmTimeout when unset.
	Confirm *ConfirmConfig
	// MaxClients bounds concurrently connected sandbox clients
	// (0 ⇒ DefaultMaxClients).
	MaxClients int
	// MaxClientFrame bounds one client request frame (0 ⇒
	// DefaultMaxClientFrame).
	MaxClientFrame int
	// Verbose logs allow/deny decisions.
	Verbose bool
	// Logf receives the decision log when Verbose. nil logs to stderr.
	// The sink may block (a backed-up stderr): records are queued and
	// DROPPED rather than allowed to gate request handling or shutdown.
	Logf func(string)
}

// Proxy is the filtering agent for one sandbox launch: one signing slot
// shared by all clients of its socket. Constructed by Listen.
type Proxy struct {
	cfg    Config
	alog   *asyncLog
	closed chan struct{}

	// The signing slot. mu guards the phase machine below; helper
	// execution and socket I/O never happen under it.
	mu      sync.Mutex
	next    uint64  // request ids (owner 0 means "free")
	owner   uint64  // the request currently holding the slot
	ph      phase   // what that request is doing
	holder  *client // the approving request's client (disconnect cancellation)
	halt    func()  // dismisses the approving request's helper
	clients map[*client]struct{}
}

// phase is the signing slot's state.
type phase int

const (
	phaseFree      phase = iota // no request holds the slot
	phaseApproving              // admitted, waiting for askpass approval
	phaseCommitted              // forwarded to the host agent (token touch may pend)
	phaseCleaning               // canceled; the helper is being dismissed and reaped
)

func (ph phase) String() string {
	switch ph {
	case phaseApproving:
		return "approving"
	case phaseCommitted:
		return "committed"
	case phaseCleaning:
		return "cleaning"
	}
	return "free"
}

// Server listens on a 0600 Unix socket with one goroutine per client.
// Close invalidates approvals, stops accepting, closes every client and
// upstream socket and waits for the handlers.
type Server struct {
	ln        net.Listener
	p         *Proxy
	wg        sync.WaitGroup
	closeOnce sync.Once
	closeErr  error
}

// Listen starts the filtering agent proxy on a fresh 0600 Unix socket at
// sockPath (removed first — a stale socket must not wedge the launch)
// and serves until Close.
func Listen(sockPath string, cfg Config) (*Server, error) {
	if cfg.Upstream == "" {
		return nil, errors.New("no upstream agent socket configured")
	}
	_ = os.Remove(sockPath)
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(sockPath, 0o600); err != nil {
		ln.Close()
		return nil, err
	}
	if cfg.MaxClients <= 0 {
		cfg.MaxClients = DefaultMaxClients
	}
	if cfg.MaxClientFrame <= 0 {
		cfg.MaxClientFrame = DefaultMaxClientFrame
	}
	if cfg.Confirm != nil && cfg.Confirm.Timeout <= 0 {
		// An unattended dialog must not hold the signing slot forever;
		// the CLI passes the zero value.
		cfg.Confirm.Timeout = DefaultConfirmTimeout
	}
	if cfg.Logf == nil {
		if cfg.Verbose {
			cfg.Logf = func(msg string) { fmt.Fprintf(os.Stderr, "sbox-sshagent: %s\n", msg) }
		} else {
			cfg.Logf = func(string) {}
		}
	}
	p := &Proxy{cfg: cfg, alog: newAsyncLog(cfg.Logf), closed: make(chan struct{})}
	s := &Server{ln: ln, p: p}
	s.wg.Add(1)
	go s.acceptLoop()
	return s, nil
}

// logf records one decision. NEVER blocking: records queue in a small
// buffer and are dropped when the sink backs up — a blocked diagnostic
// sink (a backed-up stderr under --filter-output) must not stall
// handlers, admission or shutdown.
func (p *Proxy) logf(format string, args ...any) {
	p.alog.log(fmt.Sprintf(format, args...))
}

// asyncLog decouples diagnostics from the sink: one drainer goroutine
// feeds it, senders never block (a full buffer drops), and close stops
// accepting without waiting for a blocked drain — shutdown stays
// independent of diagnostic writes.
type asyncLog struct {
	sink   func(string)
	ch     chan string
	closed bool
	mu     sync.Mutex
}

func newAsyncLog(sink func(string)) *asyncLog {
	l := &asyncLog{sink: sink, ch: make(chan string, 64)}
	go func() {
		for msg := range l.ch {
			l.sink(msg)
		}
	}()
	return l
}

func (l *asyncLog) log(msg string) {
	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		return
	}
	select {
	case l.ch <- msg:
	default: // sink backed up: drop, never block the caller
	}
	l.mu.Unlock()
}

// close stops accepting records and wakes the drainer; it does NOT
// wait for a blocked sink. Pending records are dropped on the floor —
// they are advisory.
func (l *asyncLog) close() {
	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.closed {
		l.closed = true
		close(l.ch)
	}
}

// Addr is the socket's address (the path it listens on).
func (s *Server) Addr() net.Addr { return s.ln.Addr() }

func (s *Server) acceptLoop() {
	defer s.wg.Done()
	backoff := acceptBackoff
	for {
		conn, err := s.ln.Accept()
		if err != nil {
			if !s.p.retryAccept(err, &backoff) {
				return
			}
			continue
		}
		backoff = acceptBackoff
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			s.p.serveClient(conn)
		}()
	}
}

// retryAccept paces the accept loop through any failure short of a
// closed listener or proxy shutdown (see forward.go for the rationale:
// a still-bound port must resume serving once the condition clears).
func (p *Proxy) retryAccept(err error, backoff *time.Duration) bool {
	select {
	case <-p.closed:
		return false
	default:
	}
	if errors.Is(err, net.ErrClosed) {
		return false
	}
	select {
	case <-p.closed:
	case <-time.After(*backoff):
	}
	*backoff *= 2
	if *backoff > acceptMaxBackoff {
		*backoff = acceptMaxBackoff
	}
	return true
}

// Close stops accepting, invalidates approvals (pending dialogs are
// dismissed and their helpers killed), closes every client and upstream
// socket and waits for the handlers to finish. Idempotent.
func (s *Server) Close() error {
	s.closeOnce.Do(func() {
		s.closeErr = s.p.close()
		s.ln.Close() // unblocks the accept loop
	})
	s.wg.Wait()
	return s.closeErr
}

// close invalidates the signing slot's approval and closes every live
// socket; the Server waits for its goroutines afterwards. Closing the
// sockets is what unblocks handlers parked on the upstream or the
// client, so the wait always makes progress — and it never waits on
// the (possibly blocked) diagnostic sink.
func (p *Proxy) close() error {
	close(p.closed)
	p.mu.Lock()
	var halt func()
	if p.ph == phaseApproving {
		p.ph = phaseCleaning
		halt = p.halt
		p.halt = nil
	}
	clients := make([]*client, 0, len(p.clients))
	for c := range p.clients {
		clients = append(clients, c)
	}
	p.mu.Unlock()
	if halt != nil {
		halt() // dismiss the pending dialog outside the lock
	}
	for _, c := range clients {
		c.shutdown()
	}
	p.alog.close()
	return nil
}

// ------------------------------------------------------------------ slot ---

// allocID hands out the next request id (owner 0 means the slot is
// free, so ids start at 1).
func (p *Proxy) allocID() uint64 {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.next++
	return p.next
}

// approve runs the confirmation helper and, on success, commits the
// request under the same mutex that checked the phase: only the owner
// still in the approving phase may commit, and the commit is atomic
// with the check so no collision can slip in between approval and
// forwarding. The commit itself (phase change) happens here — before
// sign() writes the first upstream byte. The commit gate also requires
// the proxy to still be live and the holder to still be connected:
// both mark that fact BEFORE flipping the phase (gone() closes goneCh
// ahead of its cancellation, close() closes p.closed ahead of its
// critical section), so a helper succeeding inside that window would
// still match the approving phase here — the gate closes exactly that
// race, whichever side wins the mutex.
func (p *Proxy) approve(ctx context.Context, id uint64, keyBlob []byte) bool {
	cfg := p.cfg.Confirm
	if cfg.Timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, cfg.Timeout)
		defer cancel()
	}
	err := runConfirmHelper(ctx, cfg, keyBlob)
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.owner != id || p.ph != phaseApproving || p.isClosed() {
		// Canceled (collision, disconnect, shutdown) or the launcher
		// is closing: even a zero exit is discarded — the approval no
		// longer matches a live request awaiting one.
		return false
	}
	// The holder may have gone away while the helper ran: gone() marks
	// the disconnect (goneCh) BEFORE it cancels the approving phase, so
	// the checks above can still pass for a client that already left.
	// The holder is re-checked under the SAME mutex the commit takes —
	// the disconnect is caught on one side or the other, exactly like
	// admitSign's admission race.
	if p.holder != nil && p.holder.isGone() {
		return false // the client left: its signature stays unsigned
	}
	if err != nil {
		return false // denial, helper failure or timeout: unsigned
	}
	p.ph = phaseCommitted // committed: the host agent may now sign
	p.halt = nil
	p.holder = nil
	return true
}

// release frees the slot — but only for the request that owns it: a
// stale callback must never release or authorize a later request. The
// owner's handler calls this exactly once on every path (deferred).
func (p *Proxy) release(id uint64) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.owner == id {
		p.owner = 0
		p.ph = phaseFree
		p.holder = nil
		p.halt = nil
	}
}

// cancelApprovingFor cancels the approval a specific client is waiting
// on (it disconnected). Returns the dismissal function to invoke
// outside the lock, or nil when this client holds no approval.
func (p *Proxy) cancelApprovingFor(c *client) func() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.ph != phaseApproving || p.holder != c {
		return nil
	}
	p.ph = phaseCleaning
	halt := p.halt
	p.halt = nil
	p.holder = nil
	return halt
}

// ---------------------------------------------------------------- client ---

// track registers a client connection. false ⇒ refuse (the proxy is
// closing or the client budget is exhausted); the caller closes the
// connection. Registered clients are always reachable by close()'s
// snapshot: both hold mu, and a track that sees a closed proxy refuses.
// The refusal log happens OUTSIDE the mutex: the slot mutex is the one
// shutdown uses to cancel approvals, and logging (a possibly slow
// sink) must never hold it up.
func (p *Proxy) track(c *client) bool {
	p.mu.Lock()
	select {
	case <-p.closed:
		p.mu.Unlock()
		return false
	default:
	}
	if len(p.clients) >= p.cfg.MaxClients {
		p.mu.Unlock()
		p.logf("refusing connection: client budget of %d exhausted", p.cfg.MaxClients)
		return false
	}
	if p.clients == nil {
		p.clients = make(map[*client]struct{})
	}
	p.clients[c] = struct{}{}
	p.mu.Unlock()
	return true
}

func (p *Proxy) untrack(c *client) {
	p.mu.Lock()
	delete(p.clients, c)
	p.mu.Unlock()
}

func (p *Proxy) isClosed() bool {
	select {
	case <-p.closed:
		return true
	default:
		return false
	}
}

// pending is one in-order response promise: the reader enqueues it
// before dispatching the request, the handler delivers exactly one
// response frame into ch, and the writer consumes them in order.
type pending struct {
	ch chan []byte
}

// client is one sandbox-side agent connection with its dedicated
// upstream connection.
type client struct {
	p    *Proxy
	conn net.Conn

	exMu     sync.Mutex // serializes exchanges (write + reply); NEVER held by teardown
	setMu    sync.Mutex // guards the up field only (never held across I/O)
	up       net.Conn   // immutable once dialed; closed through setMu reads
	broken   atomic.Bool
	replies  chan upReply  // one reply per request, delivered by readUpstream
	breakCh  chan struct{} // closed once when the upstream dies
	breakOne sync.Once
	doneCh   chan struct{} // closed when the session is being torn down
	doneOne  sync.Once
	goneCh   chan struct{} // closed once when the peer goes away (or is closed)
	goneOne  sync.Once
	// chainTail is the most recent EXCHANGE-ELIGIBLE frame's baton; only
	// the dispatcher (one goroutine) touches it. Frames that can reach
	// the upstream chain through it so exchanges happen in ARRIVAL
	// order even though handlers run on separate goroutines.
	chainTail *baton
}

// baton preserves ARRIVAL order between per-frame handler goroutines
// for frames that can reach the upstream. pass() is called exactly once
// per member: at exchange-mutex acquisition when it goes upstream, and
// on handler exit otherwise — after waiting for its own predecessor
// (frameOrder.release). A successor exchange therefore starts strictly
// after its predecessor acquired the mutex — the agent sees upstream
// frames in the order the client sent them (a sign overtaking its
// connection's session-bind would break destination-constrained keys).
type baton struct {
	ch   chan struct{}
	pass func()
}

func newBaton() *baton {
	b := &baton{ch: make(chan struct{})}
	b.pass = sync.OnceFunc(func() { close(b.ch) })
	return b
}

func (b *baton) wait() { <-b.ch }

// frameOrder is one frame's link in the exchange arrival-order chain:
// nil prev ⇒ nothing to wait for; nil next ⇒ the frame never reaches
// the upstream and is not a chain member at all.
type frameOrder struct {
	prev *baton
	next *baton
}

// pass releases this frame's successors WITHOUT waiting for its own
// predecessor — the dispatcher's teardown abort path only: the session
// is ending, and a frame nobody will dispatch must not stall the ones
// already queued behind it.
func (o frameOrder) pass() {
	if o.next != nil {
		o.next.pass()
	}
}

// release is the handler's exit path for a chain member that never
// exchanges (a denied or canceled sign, or a panic before exchange):
// wait for the OWN predecessor first, then pass the own baton. Passing
// without waiting would break the chain's transitivity — a successor's
// exchange could line up while frames sent BEFORE this one have not
// gone upstream yet, e.g. a listing overtaking an earlier session-bind.
func (o frameOrder) release() {
	if o.prev != nil {
		o.prev.wait()
	}
	o.pass()
}

// signalDone ends the session's teardown signal. The dispatcher's queue
// admission observes it: a Go channel send cannot be unblocked by
// closing sockets, so the writer failing (or the proxy closing) must
// wake the dispatcher directly instead of wedging Close forever.
func (c *client) signalDone() {
	c.doneOne.Do(func() { close(c.doneCh) })
}

// upReply is one upstream response frame, or the read error that ended
// the upstream.
type upReply struct {
	body []byte
	err  error
}

// serveClient runs one client's session: a reader goroutine (framing;
// it parks only on the frame backlog, never on a completed read), a
// hangup watcher (peer-closure detection, independent of
// backpressure), a writer (responses in request order) and the inline
// dispatcher (admission, the arrival-order chain, one bounded handler
// goroutine per outstanding request).
func (p *Proxy) serveClient(conn net.Conn) {
	c := &client{p: p, conn: conn, breakCh: make(chan struct{}), doneCh: make(chan struct{}), goneCh: make(chan struct{})}
	c.chainTail = newBaton()
	c.chainTail.pass() // the first chain member has no predecessor
	if !p.track(c) {
		conn.Close()
		return
	}
	defer p.untrack(c)
	defer c.closeUpstream()
	defer conn.Close()

	queue := make(chan *pending, maxInFlight) // ordered response promises
	frames := make(chan []byte, maxInFlight)  // whole frames read, not yet dispatched
	var wg sync.WaitGroup
	wg.Add(1) // the reader: the ONLY goroutine that reads the socket
	go func() { defer wg.Done(); c.readFrames(frames) }()
	wg.Add(1) // the hangup watcher: disconnect detection under backpressure
	go func() { defer wg.Done(); c.watchHangup() }()
	wg.Add(1) // the writer
	go func() { defer wg.Done(); c.writeLoop(queue) }()
	c.dispatchLoop(frames, queue, &wg)
	wg.Wait()
	// Every handler is done; committed exchanges finished or failed and
	// the deferred closeUpstream ends the session's upstream too.
}

// readFrames is the session's ONLY socket reader. It parks on the
// frame backlog (bounded: a client pipelining past the budget blocks
// in its own socket write — kernel backpressure, not launcher memory),
// never mid-read, so every disconnect that is not hidden behind a full
// backlog is read as EOF immediately. The backlog case is covered by
// watchHangup.
func (c *client) readFrames(frames chan<- []byte) {
	defer close(frames)
	p := c.p
	for {
		frame, err := readFrame(c.conn, p.cfg.MaxClientFrame)
		if err != nil {
			if !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
				p.logf("closing client: %v", err)
			}
			c.gone()
			return
		}
		select {
		case frames <- frame:
		case <-c.goneCh: // the peer left while this frame was in hand
			return
		case <-c.doneCh: // the session is over; stop reading
			return
		}
	}
}

// epollCreate and epollWait are the hangup watcher's epoll calls.
// Package variables — like runConfirmHelper — so the fail-closed
// regression tests can force a setup or monitoring failure on an
// otherwise real session.
var (
	epollCreate = syscall.EpollCreate1
	epollWait   = syscall.EpollWait
)

// watchHangup detects the peer closing the connection WHILE the reader
// is parked on a full frame backlog — exactly when a read cannot: the
// socket then still holds the client's queued frames plus the EOF, and
// only the backlog draining (gated on, say, a pending approval) would
// ever surface it. Linux epoll(7) reports EPOLLRDHUP/EPOLLHUP on peer
// shutdown even with unread data queued, so this watcher closes goneCh
// — canceling the pending approval — the moment the peer leaves. It
// polls on a short interval: epoll cannot be combined with channel
// selects, and the cost (a few syscalls per second per client) is
// noise. A watcher that cannot be established — a connection epoll
// cannot watch, a failed setup call — or that fails while monitoring
// ENDS the session instead: the disconnect guarantee would otherwise
// silently lapse exactly when the reader is parked behind a full
// backlog, and an approval could commit for a client that already
// left. Fail closed, never blind.
func (c *client) watchHangup() {
	sc, ok := c.conn.(syscall.Conn)
	if !ok {
		c.p.logf("closing client: connection cannot be watched for hangup")
		c.gone()
		return
	}
	raw, err := sc.SyscallConn()
	if err != nil {
		c.p.logf("closing client: hangup watcher: %v", err)
		c.gone()
		return
	}
	epfd, err := epollCreate(0)
	if err != nil {
		c.p.logf("closing client: hangup watcher: %v", err)
		c.gone()
		return
	}
	defer syscall.Close(epfd)
	added := false
	ctlErr := raw.Control(func(fd uintptr) {
		ev := syscall.EpollEvent{Events: syscall.EPOLLRDHUP | syscall.EPOLLHUP}
		added = syscall.EpollCtl(epfd, syscall.EPOLL_CTL_ADD, int(fd), &ev) == nil
	})
	if ctlErr != nil || !added {
		if ctlErr == nil {
			ctlErr = errors.New("epoll registration failed")
		}
		c.p.logf("closing client: hangup watcher: %v", ctlErr)
		c.gone()
		return
	}
	events := make([]syscall.EpollEvent, 1)
	for {
		n, err := epollWait(epfd, events, int(hangupPollInterval.Milliseconds()))
		if err != nil && err != syscall.EINTR {
			c.p.logf("closing client: hangup watcher: %v", err)
			c.gone() // monitoring failed: fail closed, never blind
			return
		}
		if n > 0 {
			c.gone() // the peer went away: cancel what it was waiting on
			return
		}
		select {
		case <-c.doneCh: // the session ended another way
			return
		default:
		}
		// The conn may also be closed under us (gone/shutdown): the
		// kernel auto-drops a closed file description from every epoll
		// set, so the wait simply times out until doneCh fires.
	}
}

// dispatchLoop processes whole frames in ARRIVAL order: sign admission
// (the slot belongs to the first complete request to arrive), the
// exchange arrival-order chain, and one bounded handler goroutine per
// outstanding request. It parks only on response-queue admission — and
// that park watches the session's teardown signal AND the peer-gone
// signal: a channel send cannot be unblocked by closing sockets.
func (c *client) dispatchLoop(frames <-chan []byte, queue chan<- *pending, wg *sync.WaitGroup) {
	defer close(queue) // every promise is enqueued before this returns
	p := c.p
	for {
		var frame []byte
		select {
		case f, ok := <-frames:
			if !ok {
				return
			}
			frame = f
		case <-c.goneCh:
			// The peer is gone: frames still queued behind the budget
			// are dropped — no promise exists for them, so nobody
			// waits.
			return
		case <-c.doneCh:
			return
		}
		// A frame dequeued concurrently with the peer going away is
		// dropped too: its reply could never be written, and a sign
		// admitted now would raise an approval dialog for a session
		// that already left (admitSign re-checks under the slot mutex,
		// which is what closes that race exactly).
		select {
		case <-c.goneCh:
			return
		case <-c.doneCh:
			return
		default:
		}
		r := &pending{ch: make(chan []byte, 1)}
		// Sign admission happens HERE, synchronously, before the
		// handler goroutine exists: goroutines may be scheduled out of
		// order, and the signing slot must be claimed in ARRIVAL order —
		// the first complete, well-formed request to arrive owns it, a
		// later one collides. A collision cancels a pending approval
		// dialog under the mutex and dismisses its helper outside it
		// (before the handler runs, so a late helper success can never
		// commit). Malformed signs never claim anything.
		var claim *signClaim
		if len(frame) > 0 && frame[0] == cmdSignRequest && parseSignRequestOK(frame) {
			claim = p.admitSign(c)
		}
		// Every frame joins the exchange arrival-order chain before
		// dispatch — but only frames that CAN reach the upstream:
		// identity listings, valid session binds and ADMITTED signs
		// (a colliding or malformed sign never exchanges, so it must
		// not delay its successors). The chain link travels with the
		// frame; exchange() waits on prev and passes next at mutex
		// acquisition, any other exit releases next via the handler's
		// defer — after waiting for prev.
		var ord frameOrder
		if exchangeEligible(frame, claim) {
			next := newBaton()
			ord.prev = c.chainTail
			ord.next = next
			c.chainTail = next
		}
		// A full response queue must not wedge the session forever: a
		// channel send cannot be unblocked by closing sockets, so queue
		// admission also watches the session's teardown signal (the
		// writer failed, or the proxy is closing) and the peer-gone
		// signal (the client left with the pipeline full).
		aborted := false
		select {
		case queue <- r:
		case <-c.doneCh:
			aborted = true
		case <-c.goneCh:
			aborted = true
		}
		if aborted {
			// The frame is dropped: nobody will dispatch it. Undo what
			// admission took — an orphaned claim would hold the slot
			// with no handler to release it — and pass the chain link
			// so a queued successor cannot stall on it.
			if claim != nil {
				claim.cancel()
				p.release(claim.id)
			}
			ord.pass()
			return
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			// A handler that never exchanges (a denied sign, a panic)
			// still waits for its predecessor before releasing its
			// successors: the chain is transitive on EVERY path.
			defer ord.release()
			defer func() {
				if v := recover(); v != nil {
					p.logf("handler panic: %v", v)
					r.ch <- failureReply()
				}
			}()
			r.ch <- c.dispatch(frame, claim, ord)
		}()
	}
}

// exchangeEligible reports whether a frame can reach the upstream and
// therefore joins the exchange arrival-order chain. The classification
// mirrors dispatch's: a listing with a clean body, a valid
// session-bind, or a sign whose claim was admitted (approval may still
// deny it — the baton passes when that resolves).
func exchangeEligible(frame []byte, claim *signClaim) bool {
	if len(frame) == 0 {
		return false
	}
	switch frame[0] {
	case cmdRequestIdentities:
		return len(frame) == 1
	case cmdSignRequest:
		return claim != nil && claim.admitted
	case cmdExtension:
		name, rest, ok := getSSHString(frame[1:])
		return ok && string(name) == sessionBindName && parseSessionBind(rest)
	}
	return false
}

// disconnect tears down the client side: the approval this client owns
// is canceled (the dialog is dismissed, the request fails unsigned);
// committed requests are left to finish — from the commit point on, the
// host agent may produce a signature even if this connection closes.
func (c *client) disconnect() {
	c.conn.Close()
	if halt := c.p.cancelApprovingFor(c); halt != nil {
		halt()
	}
}

// gone ends the client side of the session: the peer disconnected, the
// framing broke, or it pipelined past the budget. Idempotent. The
// approval this client is waiting on is canceled — its dialog is
// dismissed and its signature stays unsigned — while committed requests
// finish. goneCh wakes the dispatcher (which may be parked on a full
// response queue) the MOMENT the peer leaves, not whenever a handler
// happens to finish and free a slot: with the whole pipeline wedged
// behind one pending approval, no slot would ever free until the user
// answered the dialog of a client that is already gone.
func (c *client) gone() {
	c.goneOne.Do(func() { close(c.goneCh) })
	c.disconnect()
}

// isGone reports whether the peer has left (or the session was closed
// for pipelining past the budget).
func (c *client) isGone() bool {
	select {
	case <-c.goneCh:
		return true
	default:
		return false
	}
}

// writeLoop writes responses in REQUEST order (the promise queue),
// waiting for each response before writing it: a request that fails
// instantly behind a slow one (a held token touch) still answers after
// it. When the upstream dies mid-session, the writer — the sole owner
// of that decision — first answers every already-queued promise in
// order (a completed exchange keeps its reply; a broken one answers
// FAILURE), and only then closes the client connection: the session
// ends without losing a response the agent already produced.
//
// Exiting ALWAYS signals the session teardown and closes the client
// socket: the reader may be parked in a blocking read (it never parks
// on backpressure), and without this the session could not end before
// the peer speaks again. The teardown signal also wakes the dispatcher
// — it may be parked on a full response queue, and a channel send
// cannot be unblocked by closing sockets.
func (c *client) writeLoop(queue <-chan *pending) {
	defer c.signalDone()
	for {
		select {
		case r, ok := <-queue:
			if !ok {
				// The dispatcher is gone: the session is over. Close the
				// socket so the reader stops waiting for a peer that has
				// nothing left to say.
				c.conn.Close()
				return
			}
			resp := <-r.ch
			if err := writeFrame(c.conn, resp); err != nil {
				// The write failed (the peer is gone or wedged): close
				// both session ends — the reader's next read fails too.
				c.conn.Close()
				return
			}
		case <-c.breakCh:
			// Drain: every queued promise resolves (broken exchanges
			// fail fast), then the session ends.
			for {
				select {
				case r, ok := <-queue:
					if !ok {
						c.conn.Close()
						return
					}
					resp := <-r.ch
					if err := writeFrame(c.conn, resp); err != nil {
						return
					}
				default:
					c.conn.Close()
					return
				}
			}
		}
	}
}

// shutdown closes both ends of the session (launcher exit or server
// close): blocked reads and writes fail, handlers finish, and the
// proxy's Close wait completes. The teardown signal wakes a dispatcher
// parked on a full response queue, and the closed socket unblocks the
// reader goroutine's blocking read.
func (c *client) shutdown() {
	c.signalDone()
	c.conn.Close()
	c.closeUpstream()
}

// closeUpstream closes the upstream without taking the exchange mutex:
// an in-flight exchange parked on its reply must unblock (the reader
// delivers the break as an error reply), not deadlock on the lock.
func (c *client) closeUpstream() {
	c.setMu.Lock()
	up := c.up
	c.setMu.Unlock()
	if up != nil {
		up.Close()
	}
	c.broken.Store(true)
}

// dialUpstream dials the client's dedicated upstream connection and
// starts its reader. Called with the exchange mutex held.
func (c *client) dialUpstream() error {
	p := c.p
	if p.isClosed() {
		c.broken.Store(true)
		return errors.New("proxy closed")
	}
	d := net.Dialer{Timeout: dialTimeout}
	up, err := d.Dial("unix", p.cfg.Upstream)
	if err != nil {
		p.logf("upstream agent %s unreachable: %v", p.cfg.Upstream, err)
		// No session without an agent: the writer ends it after
		// draining whatever is already queued.
		c.signalBreak()
		return err
	}
	c.setMu.Lock()
	c.up = up
	c.setMu.Unlock()
	c.replies = make(chan upReply, 1)
	go c.readUpstream()
	return nil
}

// signalBreak marks the session's upstream dead and wakes the writer:
// IT ends the session (after draining every pending response in order)
// rather than a reader yanking the connection under a completed reply.
func (c *client) signalBreak() {
	c.broken.Store(true)
	c.closeUpstream()
	c.breakOne.Do(func() { close(c.breakCh) })
}

// readUpstream owns EVERY upstream read: replies are delivered to the
// waiting (serialized) exchange, and a break is noticed BETWEEN
// exchanges too — the upstream dying ends the client's session.
func (c *client) readUpstream() {
	for {
		body, err := readFrame(c.up, DefaultMaxUpstreamFrame)
		if err != nil {
			if !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
				c.p.logf("upstream broke: %v", err)
			}
			// Deliver first (buffered, best effort): an exchange parked
			// on its reply unblocks before any teardown runs.
			select {
			case c.replies <- upReply{err: err}:
			default:
			}
			c.signalBreak()
			return
		}
		c.replies <- upReply{body: body}
	}
}

// exchange forwards one complete frame upstream and reads exactly one
// response frame. The frame first waits on its predecessor's baton and
// then takes the exchange mutex: exchanges reach the host agent in
// ARRIVAL order (per-connection goroutines would otherwise race for
// the mutex, and a sign overtaking its connection's session-bind
// breaks destination-constrained keys). Passing the baton at mutex
// acquisition lets the next exchange line up while this one runs.
func (c *client) exchange(frame []byte, ord frameOrder) []byte {
	if ord.prev != nil {
		ord.prev.wait()
	}
	c.exMu.Lock()
	ord.pass() // successors may line up behind this exchange
	defer c.exMu.Unlock()
	if c.up == nil && !c.broken.Load() {
		if err := c.dialUpstream(); err != nil {
			return failureReply()
		}
	}
	if c.up == nil || c.broken.Load() {
		return failureReply()
	}
	if err := writeFrame(c.up, frame); err != nil {
		c.signalBreak()
		return failureReply()
	}
	reply := <-c.replies
	if reply.err != nil {
		// The reader already marked the break and ended the session.
		c.broken.Store(true)
		return failureReply()
	}
	return reply.body
}

// --------------------------------------------------------------- messages ---

// dispatch classifies one complete request frame and produces the
// response frame (never nil). claim is the sign admission the reader
// already made for a well-formed sign request (nil for everything
// else, including malformed signs); ord is the frame's exchange
// arrival-order link.
func (c *client) dispatch(frame []byte, claim *signClaim, ord frameOrder) []byte {
	p := c.p
	switch frame[0] {
	case cmdRequestIdentities:
		if len(frame) != 1 {
			p.logf("refuse REQUEST_IDENTITIES with trailing bytes (%d)", len(frame)-1)
			return failureReply()
		}
		return c.exchange(frame, ord)
	case cmdSignRequest:
		keyBlob, _, _, ok := parseSignRequest(frame)
		if !ok || claim == nil {
			p.logf("refuse malformed SIGN_REQUEST")
			return failureReply()
		}
		return c.sign(frame, keyBlob, claim, ord)
	case cmdExtension:
		name, rest, ok := getSSHString(frame[1:])
		if !ok {
			p.logf("refuse malformed extension request")
			return failureReply()
		}
		if string(name) != sessionBindName {
			// %q: extension names come from the sandbox and may hold
			// control bytes — never let them reach the terminal raw.
			p.logf("refuse extension %q", string(name))
			return failureReply()
		}
		if !parseSessionBind(rest) {
			p.logf("refuse malformed session-bind@openssh.com frame")
			return failureReply()
		}
		return c.exchange(frame, ord)
	default:
		// add/remove/remove-all, lock/unlock, smartcard and provider
		// management, old SSH1 codes, anything unknown: the shared
		// agent's state is not sandbox-writable.
		p.logf("refuse message type %d", frame[0])
		return failureReply()
	}
}

// signClaim is the reader's admission decision for one sign request,
// made in arrival order and executed by the handler goroutine.
type signClaim struct {
	id       uint64
	ctx      context.Context // the approval helper's cancellation
	cancel   context.CancelFunc
	admitted bool
}

// admitSign claims the signing slot for the next well-formed sign
// request from c — called by the dispatcher, synchronously, in arrival
// order. A claim with admitted=false is a collision: the holder keeps
// the slot; when the holder was waiting for approval it is marked
// canceled (phase cleaning) under the same lock and its helper
// dismissed after it — helper execution never happens under the mutex.
// The claim's context becomes the approval helper's cancellation. A
// client that is already gone never claims: its reply could not be
// delivered, and a dialog must not be raised for a session that left.
func (p *Proxy) admitSign(c *client) *signClaim {
	ctx, cancel := context.WithCancel(context.Background())
	id := p.allocID()
	claim := &signClaim{id: id, ctx: ctx, cancel: cancel}
	p.mu.Lock()
	// This check shares the slot mutex with gone()'s cancellation, so
	// a disconnect racing this admission is caught on one side or the
	// other: either the peer is already gone (refused here) or gone()
	// cancels the approving holder afterwards.
	if c.isGone() {
		p.mu.Unlock()
		cancel()
		return claim // not admitted: refused locally
	}
	switch p.ph {
	case phaseFree:
		p.owner = id
		p.holder = c
		if p.cfg.Confirm != nil {
			p.ph = phaseApproving
			p.halt = cancel
		} else {
			p.ph = phaseCommitted
		}
		p.mu.Unlock()
		claim.admitted = true
		return claim
	case phaseApproving:
		// Mark the first request canceled BEFORE dismissing its helper:
		// a helper success that races the dismissal finds cleaning, not
		// approving, and is discarded.
		p.ph = phaseCleaning
		halt := p.halt
		p.halt = nil
		p.holder = nil
		p.mu.Unlock()
		if halt != nil {
			halt() // dismiss the pending dialog outside the lock
		}
		cancel() // this claim's helper context is unused
		return claim
	default:
		// committed (token touch may pend) or cleaning: the holder
		// finishes; the second request fails immediately.
		p.mu.Unlock()
		cancel()
		return claim
	}
}

// sign executes a sign request the reader already admitted (or refused
// as a collision): optional host approval, then the ORIGINAL frame (key
// blob, data and flags untouched) forwarded verbatim. The slot release
// happens exactly once, on every path. An admitted sign holds its
// arrival-order baton until approval resolves: a successor exchange
// waits for it, exactly as a sequential agent client would wait for
// the sign's reply.
func (c *client) sign(frame []byte, keyBlob []byte, claim *signClaim, ord frameOrder) []byte {
	p := c.p
	defer claim.cancel() // dismiss our own helper on every exit path
	if !claim.admitted {
		p.logf("sign refused: slot busy (%s), key %s", p.slotPhase(), Fingerprint(keyBlob))
		return failureReply()
	}
	// From admission until this handler returns, the slot is ours; the
	// deferred release runs exactly once on every path.
	defer p.release(claim.id)
	if p.cfg.Confirm != nil {
		if !p.approve(claim.ctx, claim.id, keyBlob) {
			return failureReply()
		}
	}
	p.logf("sign forwarded: key %s", Fingerprint(keyBlob))
	return c.exchange(frame, ord)
}

// slotPhase reports the slot's current phase (for the denial log).
func (p *Proxy) slotPhase() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.ph.String()
}

// --------------------------------------------------------------- framing ---

// readFrame reads one length-prefixed frame: the prefix is validated
// BEFORE any allocation, and the body is read exactly. A zero length or
// a length over max is a framing violation (the caller closes the
// connection without answering).
func readFrame(r io.Reader, max int) ([]byte, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(hdr[:])
	if n == 0 {
		return nil, fmt.Errorf("empty frame")
	}
	if n > uint32(max) {
		return nil, fmt.Errorf("frame length %d exceeds the %d-byte bound", n, max)
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, err
	}
	return buf, nil
}

// writeFrame writes one complete length-prefixed frame in a single
// write (a split write would interleave under concurrency).
func writeFrame(w io.Writer, body []byte) error {
	buf := make([]byte, 4+len(body))
	binary.BigEndian.PutUint32(buf, uint32(len(body)))
	copy(buf[4:], body)
	_, err := w.Write(buf)
	return err
}

// failureReply is the SSH_AGENT_FAILURE message body (writeFrame adds
// the length prefix).
func failureReply() []byte { return []byte{msgFailure} }

// getSSHString splits one SSH "string" (4-byte big-endian length +
// bytes) off the front of b; ok=false when it does not fit.
func getSSHString(b []byte) (val, rest []byte, ok bool) {
	if len(b) < 4 {
		return nil, nil, false
	}
	n := binary.BigEndian.Uint32(b)
	b = b[4:]
	if uint64(n) > uint64(len(b)) {
		return nil, nil, false
	}
	return b[:n], b[n:], true
}

// parseSignRequest validates a complete SSH_AGENTC_SIGN_REQUEST body:
// key blob, data, 32-bit flags, and no trailing bytes. A malformed
// request is refused LOCALLY — it never reaches the host agent and
// never cancels a pending approval.
func parseSignRequest(body []byte) (keyBlob, data []byte, flags uint32, ok bool) {
	if len(body) < 1 || body[0] != cmdSignRequest {
		return nil, nil, 0, false
	}
	var rest []byte
	keyBlob, rest, ok = getSSHString(body[1:])
	if !ok || len(keyBlob) == 0 {
		return nil, nil, 0, false
	}
	data, rest, ok = getSSHString(rest)
	if !ok || len(data) == 0 {
		return nil, nil, 0, false
	}
	if len(rest) != 4 {
		return nil, nil, 0, false
	}
	return keyBlob, data, binary.BigEndian.Uint32(rest), true
}

// parseSessionBind validates the fields after the extension name of a
// session-bind@openssh.com frame: host key, session identifier,
// signature (three strings) and the one-byte forwarding flag, with no
// trailing bytes (PROTOCOL.agent §1). The binding itself — signature
// verification, duplicate session ids, re-binding — is the HOST
// agent's job; this only refuses frames that could not be a binding.
func parseSessionBind(rest []byte) bool {
	var s []byte
	var ok bool
	for i := 0; i < 3; i++ { // hostkey, session identifier, signature
		s, rest, ok = getSSHString(rest)
		if !ok {
			return false
		}
		_ = s
	}
	return len(rest) == 1 // bool is_forwarding
}

// parseSignRequestOK reports whether body is a complete, well-formed
// SSH_AGENTC_SIGN_REQUEST (the admission gate in the dispatcher).
func parseSignRequestOK(body []byte) bool {
	_, _, _, ok := parseSignRequest(body)
	return ok
}
