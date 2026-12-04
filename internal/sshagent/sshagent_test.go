package sshagent

// Tests for the filtering proxy: a recording fake Unix agent stands in
// for the host agent (per-connection frame log, holdable sign replies
// to simulate a hardware-token touch, breakable connections) and a
// controllable fake askpass helper stands in for the approval dialog
// (gated on a file, recording its prompt, environment and cwd).
// Barriers (files, channels, the fake's sign gate) place requests
// deterministically before or after commitment, so every assertion
// about "what reached the agent" is exact.

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

const (
	ansIdentities   = 12
	ansSignResponse = 14
)

// ---------------------------------------------------------------- helpers ---

func putString(b, s []byte) []byte {
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(s)))
	b = append(b, hdr[:]...)
	return append(b, s...)
}

func putU32(b []byte, v uint32) []byte {
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], v)
	return append(b, hdr[:]...)
}

// testKeyBlob is a stand-in ed25519 public key blob (contents are
// opaque to the proxy; only the SHA256 fingerprint ever reaches logs).
var testKeyBlob = putString(putString(nil, []byte("ssh-ed25519")), make([]byte, 32))

func signRequest(keyBlob, data []byte, flags uint32) []byte {
	b := []byte{cmdSignRequest}
	b = putString(b, keyBlob)
	b = putString(b, data)
	return putU32(b, flags)
}

func sessionBindFrame(extra ...[]byte) []byte {
	b := []byte{cmdExtension}
	b = putString(b, []byte(sessionBindName))
	b = putString(b, []byte("fake-hostkey"))
	b = putString(b, []byte("fake-session-id"))
	b = putString(b, []byte("fake-signature"))
	b = append(b, 1) // bool is_forwarding
	for _, e := range extra {
		b = append(b, e...)
	}
	return b
}

func extensionFrame(name string) []byte {
	return putString([]byte{cmdExtension}, []byte(name))
}

func identitiesAnswer() []byte {
	b := []byte{ansIdentities}
	b = putU32(b, 1)
	b = putString(b, testKeyBlob)
	return putString(b, []byte("test key"))
}

func signAnswer() []byte {
	b := []byte{ansSignResponse}
	return putString(b, []byte("fake-signature"))
}

func successFrame() []byte { return []byte{msgSuccess} }

// shortDir makes a temp dir whose paths fit a Unix socket's sun_path.
func shortDir(t *testing.T, prefix string) string {
	t.Helper()
	d, err := os.MkdirTemp("", prefix)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(d) })
	return d
}

// shellQuote single-quotes s for /bin/sh.
func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("%s: condition never became true", what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// ------------------------------------------------------------- fake agent ---

type fakeAgentConn struct {
	id     int
	conn   net.Conn
	frames [][]byte
}

// fakeAgent is the recording host agent: every connection gets an id,
// every frame is logged per connection (so tests can assert WHICH
// upstream a request reached). signGate holds sign replies (token
// touch); breakAfterBind closes the connection right after a bind;
// fatList makes identity replies large enough to saturate a client
// that never reads.
type fakeAgent struct {
	mu             sync.Mutex
	ln             net.Listener
	nextID         int
	conns          []*fakeAgentConn
	closed         int
	signGate       chan struct{}
	breakAfterBind bool
	fatList        bool
	wg             sync.WaitGroup
}

// closedConns counts upstream connections the fake agent saw finish
// (the proxy closes them when a client session ends).
func (a *fakeAgent) closedConns() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.closed
}

func startFakeAgent(t *testing.T) (*fakeAgent, string) {
	t.Helper()
	dir := shortDir(t, "sshag.")
	path := filepath.Join(dir, "agent.sock")
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatalf("fake agent listen: %v", err)
	}
	a := &fakeAgent{ln: ln}
	t.Cleanup(a.stop)
	a.wg.Add(1)
	go a.acceptLoop()
	return a, path
}

func (a *fakeAgent) stop() {
	a.ln.Close()
	a.wg.Wait()
}

func (a *fakeAgent) acceptLoop() {
	defer a.wg.Done()
	for {
		conn, err := a.ln.Accept()
		if err != nil {
			return
		}
		a.mu.Lock()
		fc := &fakeAgentConn{id: a.nextID, conn: conn}
		a.nextID++
		a.conns = append(a.conns, fc)
		a.mu.Unlock()
		a.wg.Add(1)
		go func() {
			defer a.wg.Done()
			a.serveConn(fc)
			a.mu.Lock()
			a.closed++
			a.mu.Unlock()
		}()
	}
}

func (a *fakeAgent) serveConn(fc *fakeAgentConn) {
	for {
		frame, err := readFrame(fc.conn, 1<<20)
		if err != nil {
			return
		}
		a.mu.Lock()
		fc.frames = append(fc.frames, frame)
		gate := a.signGate
		brk := a.breakAfterBind
		fat := a.fatList
		a.mu.Unlock()
		var reply []byte
		switch frame[0] {
		case cmdRequestIdentities:
			if fat {
				reply = putString([]byte{ansIdentities}, make([]byte, 300<<10))
			} else {
				reply = identitiesAnswer()
			}
		case cmdSignRequest:
			if gate != nil {
				<-gate // hold the reply: a token touch in progress
			}
			reply = signAnswer()
		case cmdExtension:
			reply = successFrame()
		default:
			reply = failureReply()
		}
		if err := writeFrame(fc.conn, reply); err != nil {
			return
		}
		if brk && len(frame) > 0 && frame[0] == cmdExtension {
			fc.conn.Close() // upstream breaks after the bind reply
			return
		}
	}
}

// release lets one held sign reply through (the token was touched).
func (a *fakeAgent) release() {
	a.mu.Lock()
	gate := a.signGate
	a.mu.Unlock()
	if gate != nil {
		gate <- struct{}{}
	}
}

// log renders the per-connection frame record ("conn0:sign").
func (a *fakeAgent) log() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	var out []string
	for _, fc := range a.conns {
		for _, f := range fc.frames {
			out = append(out, fmt.Sprintf("conn%d:%s", fc.id, frameKind(f)))
		}
	}
	return out
}

func (a *fakeAgent) count(kind string) int {
	n := 0
	for _, e := range a.log() {
		if strings.HasSuffix(e, ":"+kind) {
			n++
		}
	}
	return n
}

func (a *fakeAgent) connCount() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return len(a.conns)
}

func frameKind(f []byte) string {
	switch f[0] {
	case cmdRequestIdentities:
		return "list"
	case cmdSignRequest:
		return "sign"
	case cmdExtension:
		if name, _, ok := getSSHString(f[1:]); ok && string(name) == sessionBindName {
			return "bind"
		}
		return "ext"
	default:
		return fmt.Sprintf("type%d", f[0])
	}
}

// ------------------------------------------------------------ test client ---

type testClient struct {
	t *testing.T
	c net.Conn
}

func dialProxy(t *testing.T, path string) *testClient {
	t.Helper()
	c, err := net.Dial("unix", path)
	if err != nil {
		t.Fatalf("dial %s: %v", path, err)
	}
	return &testClient{t: t, c: c}
}

func (tc *testClient) send(body []byte) {
	tc.t.Helper()
	if err := writeFrame(tc.c, body); err != nil {
		tc.t.Fatalf("send: %v", err)
	}
}

func (tc *testClient) sendRaw(b []byte) {
	tc.t.Helper()
	if _, err := tc.c.Write(b); err != nil {
		tc.t.Fatalf("sendRaw: %v", err)
	}
}

func (tc *testClient) recv() []byte {
	tc.t.Helper()
	_ = tc.c.SetReadDeadline(time.Now().Add(5 * time.Second))
	body, err := readFrame(tc.c, 1<<20)
	if err != nil {
		tc.t.Fatalf("recv: %v", err)
	}
	return body
}

func (tc *testClient) recvFailure() {
	tc.t.Helper()
	body := tc.recv()
	if body[0] != msgFailure {
		tc.t.Fatalf("reply type = %d, want FAILURE (%d)", body[0], msgFailure)
	}
}

// closedWithin reports whether the peer closed the connection within d
// (as opposed to staying silent — a timeout).
func (tc *testClient) closedWithin(d time.Duration) bool {
	tc.t.Helper()
	_ = tc.c.SetReadDeadline(time.Now().Add(d))
	_, err := tc.c.Read(make([]byte, 1))
	if err == nil || errors.Is(err, io.EOF) {
		return true
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return false
	}
	return true
}

func (tc *testClient) close() { _ = tc.c.Close() }

// ------------------------------------------------------------ fake askpass ---

// writeHelper writes a fake askpass at dir/askpass. It records its
// pid, the prompt, full environment and cwd, touches dir/started, then
// runs the body. The gate variant waits for dir/go before exiting 0.
func writeHelper(t *testing.T, dir, body string) string {
	t.Helper()
	p := filepath.Join(dir, "askpass")
	script := "#!/bin/sh\n" +
		"echo $$ > " + shellQuote(filepath.Join(dir, "pid")) + "\n" +
		"printf '%s\\n' \"$1\" > " + shellQuote(filepath.Join(dir, "prompt")) + "\n" +
		"env > " + shellQuote(filepath.Join(dir, "env")) + "\n" +
		"pwd > " + shellQuote(filepath.Join(dir, "cwd")) + "\n" +
		"touch " + shellQuote(filepath.Join(dir, "started")) + "\n" +
		body + "\n"
	if err := os.WriteFile(p, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

const helperApprove = "exit 0"
const helperDeny = "exit 1"

// gateHelper waits for the go file, then approves. Killed before it
// appears ⇒ the kill won (no done file).
func gateHelper(dir string) string {
	return "while [ ! -e " + shellQuote(filepath.Join(dir, "go")) + " ]; do sleep 0.05; done\n" +
		"touch " + shellQuote(filepath.Join(dir, "done")) + "\nexit 0"
}

func releaseGate(t *testing.T, dir string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, "go"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
}

// --------------------------------------------------------------- fixtures ---

func startProxy(t *testing.T, upstream string, mut ...func(*Config)) (*Server, string) {
	t.Helper()
	dir := shortDir(t, "sshpx.")
	path := filepath.Join(dir, "proxy.sock")
	cfg := Config{Upstream: upstream}
	for _, m := range mut {
		m(&cfg)
	}
	srv, err := Listen(path, cfg)
	if err != nil {
		t.Fatalf("proxy listen: %v", err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	return srv, path
}

// ------------------------------------------------------------ filtering ---

func TestFilterForwarding(t *testing.T) {
	agent, agentPath := startFakeAgent(t)
	_, proxyPath := startProxy(t, agentPath)

	t.Run("denied operations stay local", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			body []byte
		}{
			{"add identity", []byte{17, 0, 0, 0, 0}},
			{"remove identity", []byte{18, 0, 0, 0, 0}},
			{"remove all identities", []byte{19}},
			{"add smartcard key", []byte{20, 0, 0, 0, 0, 'p', 'k'}},
			{"remove smartcard key", []byte{21, 0, 0, 0, 0, 'p', 'k'}},
			{"lock", []byte{22, 0, 0, 0, 0, 'p', 'w'}},
			{"unlock", []byte{23, 0, 0, 0, 0, 'p', 'w'}},
			{"add constrained identity", []byte{25, 0, 0, 0, 0}},
			{"add constrained smartcard", []byte{26, 0, 0, 0, 0}},
			{"unknown type", []byte{99, 42}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				c := dialProxy(t, proxyPath)
				defer c.close()
				c.send(tc.body)
				c.recvFailure()
				// refused, not fatal: the connection stays usable
				c.send([]byte{cmdRequestIdentities})
				if body := c.recv(); body[0] != ansIdentities {
					t.Fatalf("connection wedged: reply type %d", body[0])
				}
			})
		}
	})

	t.Run("other extensions are refused locally", func(t *testing.T) {
		c := dialProxy(t, proxyPath)
		defer c.close()
		for _, name := range []string{
			"restrict-destination-v00@openssh.com",
			"associated-certs-v00@openssh.com",
			"query",
			"junk\x00name",
		} {
			c.send(extensionFrame(name))
			c.recvFailure()
		}
	})

	t.Run("allowed operations are forwarded on one upstream", func(t *testing.T) {
		c := dialProxy(t, proxyPath)
		defer c.close()
		c.send([]byte{cmdRequestIdentities})
		if body := c.recv(); body[0] != ansIdentities {
			t.Fatalf("identities reply type = %d", body[0])
		}
		c.send(signRequest(testKeyBlob, []byte("data"), 0))
		if body := c.recv(); body[0] != ansSignResponse {
			t.Fatalf("sign reply type = %d", body[0])
		}
		c.send(sessionBindFrame())
		if body := c.recv(); body[0] != msgSuccess {
			t.Fatalf("bind reply type = %d", body[0])
		}
	})

	want := []string{"conn10:list", "conn10:sign", "conn10:bind"}
	// The denied subtests each performed one list; the allowed subtest
	// did list+sign+bind on ONE connection. Refused clients never even
	// dial upstream (lazy, per client).
	got := agent.log()
	if len(got) != len(want)+10 {
		t.Fatalf("agent log = %v", got)
	}
	for _, e := range got[:len(got)-len(want)] {
		if !strings.HasSuffix(e, ":list") {
			t.Errorf("a denied operation reached the agent: %v", got)
			break
		}
	}
	if g := got[len(got)-len(want):]; strings.Join(g, ",") != strings.Join(want, ",") {
		t.Errorf("forwarded frames = %v, want %v (one connection, in order)", g, want)
	}
}

func TestMalformedRequests(t *testing.T) {
	agent, agentPath := startFakeAgent(t)
	_, proxyPath := startProxy(t, agentPath)

	t.Run("malformed sign bodies are refused locally", func(t *testing.T) {
		c := dialProxy(t, proxyPath)
		defer c.close()
		c.send([]byte{cmdSignRequest}) // no fields
		c.recvFailure()
		c.send(putString([]byte{cmdSignRequest}, testKeyBlob)) // missing data+flags
		c.recvFailure()
		c.send(putString(putString([]byte{cmdSignRequest}, testKeyBlob), []byte("d")))
		c.recvFailure() // missing flags
		body := signRequest(testKeyBlob, []byte("d"), 0)
		c.send(append(body, 0, 0, 0, 0)) // trailing bytes
		c.recvFailure()
		c.send([]byte{cmdSignRequest, 0, 0, 0, 0xff}) // key blob length overruns the body
		c.recvFailure()
		// still usable
		c.send([]byte{cmdRequestIdentities})
		if body := c.recv(); body[0] != ansIdentities {
			t.Fatalf("connection wedged after malformed signs: %d", body[0])
		}
	})

	t.Run("malformed session-bind frames are refused locally", func(t *testing.T) {
		c := dialProxy(t, proxyPath)
		defer c.close()
		c.send(sessionBindFrame([]byte{0, 0})) // trailing bytes
		c.recvFailure()
		c.send(putString([]byte{cmdExtension}, []byte(sessionBindName))) // no fields
		c.recvFailure()
		b := sessionBindFrame()
		c.send(b[:len(b)-1]) // missing the forwarding bool
		c.recvFailure()
		c.send([]byte{cmdRequestIdentities})
		if body := c.recv(); body[0] != ansIdentities {
			t.Fatalf("connection wedged after malformed binds: %d", body[0])
		}
	})

	t.Run("list with trailing bytes is refused", func(t *testing.T) {
		c := dialProxy(t, proxyPath)
		defer c.close()
		c.send([]byte{cmdRequestIdentities, 0})
		c.recvFailure()
	})

	for _, e := range agent.log() {
		if !strings.HasSuffix(e, ":list") {
			t.Errorf("a malformed request reached the agent: %v", agent.log())
			break
		}
	}
}

// --------------------------------------------------------------- framing ---

func TestFraming(t *testing.T) {
	t.Run("fragmented frames are reassembled", func(t *testing.T) {
		_, agentPath := startFakeAgent(t)
		_, proxyPath := startProxy(t, agentPath)
		c := dialProxy(t, proxyPath)
		defer c.close()
		body := []byte{cmdRequestIdentities}
		var hdr [4]byte
		binary.BigEndian.PutUint32(hdr[:], uint32(len(body)))
		c.sendRaw(hdr[:2])
		time.Sleep(20 * time.Millisecond)
		c.sendRaw(hdr[2:])
		c.sendRaw(body)
		if got := c.recv(); got[0] != ansIdentities {
			t.Fatalf("reply type = %d", got[0])
		}
	})

	t.Run("zero-length frame closes the connection unanswered", func(t *testing.T) {
		agent, agentPath := startFakeAgent(t)
		_, proxyPath := startProxy(t, agentPath)
		c := dialProxy(t, proxyPath)
		c.sendRaw([]byte{0, 0, 0, 0})
		if !c.closedWithin(2 * time.Second) {
			t.Fatal("connection stayed open after a zero-length frame")
		}
		if agent.connCount() != 0 {
			t.Errorf("the agent saw %d connections; a framing violation must never dial upstream", agent.connCount())
		}
	})

	t.Run("oversized frame is refused before allocation", func(t *testing.T) {
		agent, agentPath := startFakeAgent(t)
		_, proxyPath := startProxy(t, agentPath, func(c *Config) { c.MaxClientFrame = 64 })
		c := dialProxy(t, proxyPath)
		c.sendRaw([]byte{0, 0, 1, 0}) // claims 256 bytes
		if !c.closedWithin(2 * time.Second) {
			t.Fatal("connection stayed open after an oversized frame")
		}
		if agent.connCount() != 0 {
			t.Errorf("the agent saw %d connections after an oversized frame", agent.connCount())
		}
	})

	t.Run("a truncated frame is never answered", func(t *testing.T) {
		_, agentPath := startFakeAgent(t)
		_, proxyPath := startProxy(t, agentPath)
		c := dialProxy(t, proxyPath)
		c.sendRaw([]byte{0, 0, 0, 100})
		c.sendRaw([]byte("only ten!"))
		if c.closedWithin(300 * time.Millisecond) {
			t.Fatal("connection closed before the peer finished sending (a partial frame must not be answered)")
		}
		c.close()
	})

	t.Run("client budget is enforced", func(t *testing.T) {
		_, agentPath := startFakeAgent(t)
		_, proxyPath := startProxy(t, agentPath, func(c *Config) { c.MaxClients = 1 })
		c1 := dialProxy(t, proxyPath)
		defer c1.close()
		// Establish c1 first (its registration races the second dial
		// otherwise).
		c1.send([]byte{cmdRequestIdentities})
		if body := c1.recv(); body[0] != ansIdentities {
			t.Fatalf("reply type = %d", body[0])
		}
		c2 := dialProxy(t, proxyPath)
		if !c2.closedWithin(2 * time.Second) {
			t.Fatal("a second client was served past the client budget")
		}
		c1.send([]byte{cmdRequestIdentities})
		if body := c1.recv(); body[0] != ansIdentities {
			t.Fatalf("the first client stopped working: %d", body[0])
		}
	})
}

// --------------------------------------------------------- binding lifetime ---

// TestFrameOrderRelease pins the chain semantics for a member that
// never exchanges (a denied or canceled sign): it must WAIT for its
// own predecessor before passing its own baton. Passing without
// waiting breaks the chain's transitivity — a successor's exchange
// could then line up while frames sent before this one have not gone
// upstream (a listing overtaking an earlier session-bind).
func TestFrameOrderRelease(t *testing.T) {
	prev := newBaton() // the predecessor's baton: still held
	next := newBaton() // this frame's baton: successors wait on it
	ord := frameOrder{prev: prev, next: next}

	done := make(chan struct{})
	go func() { ord.release(); close(done) }()

	select {
	case <-done:
		t.Fatal("release passed the baton without waiting for its predecessor")
	case <-time.After(150 * time.Millisecond):
	}
	prev.pass()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("release did not pass after its predecessor did")
	}
}

// TestUpstreamArrivalOrder pins ARRIVAL order of upstream exchanges:
// per-frame handler goroutines must not race for the exchange mutex —
// a sign overtaking its connection's session-bind would break
// destination-constrained keys, and the agent must observe every
// connection's frames exactly in the order the client sent them.
func TestUpstreamArrivalOrder(t *testing.T) {
	t.Run("pipelined exchanges", func(t *testing.T) {
		agent, agentPath := startFakeAgent(t)
		_, proxyPath := startProxy(t, agentPath)

		c := dialProxy(t, proxyPath)
		defer c.close()
		// Pipelined with no waiting in between: bind, list, sign.
		c.send(sessionBindFrame())
		c.send([]byte{cmdRequestIdentities})
		c.send(signRequest(testKeyBlob, []byte("data"), 0))
		if body := c.recv(); body[0] != msgSuccess {
			t.Fatalf("bind reply = %d", body[0])
		}
		if body := c.recv(); body[0] != ansIdentities {
			t.Fatalf("list reply = %d", body[0])
		}
		if body := c.recv(); body[0] != ansSignResponse {
			t.Fatalf("sign reply = %d", body[0])
		}
		want := "conn0:bind,conn0:list,conn0:sign"
		if got := strings.Join(agent.log(), ","); got != want {
			t.Errorf("agent log = %s, want %s (arrival order, one connection)", got, want)
		}
	})

	t.Run("a sign awaiting approval holds the order for its successors", func(t *testing.T) {
		agent, agentPath := startFakeAgent(t)
		dir := shortDir(t, "sshao.")
		helper := writeHelper(t, dir, gateHelper(dir)) // approval pending
		_, proxyPath := startProxy(t, agentPath, confirmCfg(helper, dir, 30*time.Second))

		c := dialProxy(t, proxyPath)
		defer c.close()
		c.send(signRequest(testKeyBlob, []byte("a"), 0))
		waitFor(t, "the helper to start", func() bool {
			return fileExists(filepath.Join(dir, "started"))
		})
		// A later exchange on the SAME connection must not overtake the
		// pending sign: strict arrival order, exactly as a sequential
		// agent client would experience.
		c.send([]byte{cmdRequestIdentities})
		time.Sleep(200 * time.Millisecond)
		if got := agent.count("list"); got != 0 {
			t.Fatalf("a list reached the agent while the sign's approval was still pending")
		}
		releaseGate(t, dir) // approve: the sign exchanges, then the list
		if body := c.recv(); body[0] != ansSignResponse {
			t.Fatalf("sign reply = %d", body[0])
		}
		if body := c.recv(); body[0] != ansIdentities {
			t.Fatalf("list reply = %d", body[0])
		}
		if got := strings.Join(agent.log(), ","); got != "conn0:sign,conn0:list" {
			t.Errorf("agent log = %s, want conn0:sign,conn0:list (the sign first)", got)
		}
	})

	t.Run("a denied sign still holds its place in the order", func(t *testing.T) {
		agent, agentPath := startFakeAgent(t)
		dir := shortDir(t, "sshdd.")
		helper := writeHelper(t, dir, helperDeny)
		_, proxyPath := startProxy(t, agentPath, confirmCfg(helper, dir, 0))

		c := dialProxy(t, proxyPath)
		defer c.close()
		// bind, then a sign that is DENIED, then a listing: the denied
		// sign must not release the listing before the bind has gone
		// upstream — the frame consumes its place in the chain exactly
		// as a sequential agent client would.
		c.send(sessionBindFrame())
		c.send(signRequest(testKeyBlob, []byte("x"), 0))
		c.send([]byte{cmdRequestIdentities})
		if body := c.recv(); body[0] != msgSuccess {
			t.Fatalf("bind reply = %d", body[0])
		}
		c.recvFailure() // the denied sign
		if body := c.recv(); body[0] != ansIdentities {
			t.Fatalf("list reply = %d", body[0])
		}
		if got := strings.Join(agent.log(), ","); got != "conn0:bind,conn0:list" {
			t.Errorf("agent log = %s, want conn0:bind,conn0:list (the listing must not overtake the bind)", got)
		}
	})

	t.Run("refused frames never delay their successors", func(t *testing.T) {
		agent, agentPath := startFakeAgent(t)
		_, proxyPath := startProxy(t, agentPath)

		c := dialProxy(t, proxyPath)
		defer c.close()
		c.send(append(signRequest(testKeyBlob, []byte("b"), 0), 0)) // malformed: local refusal
		c.send([]byte{19})                                          // denied: local refusal
		c.send([]byte{cmdRequestIdentities})
		if body := c.recv(); body[0] != msgFailure {
			t.Fatalf("malformed sign reply = %d", body[0])
		}
		c.recvFailure()
		if body := c.recv(); body[0] != ansIdentities {
			t.Fatalf("list reply = %d", body[0])
		}
		if got := agent.count("list"); got != 1 {
			t.Errorf("agent list count = %d, want 1", got)
		}
	})
}

func TestBindingLifetime(t *testing.T) {
	agent, agentPath := startFakeAgent(t)
	_, proxyPath := startProxy(t, agentPath)

	// A client's bind and sign must reach the SAME upstream connection
	// (OpenSSH records the binding there).
	cA := dialProxy(t, proxyPath)
	cA.send(sessionBindFrame())
	if body := cA.recv(); body[0] != msgSuccess {
		t.Fatalf("bind reply = %d", body[0])
	}
	cA.send(signRequest(testKeyBlob, []byte("data"), 0))
	if body := cA.recv(); body[0] != ansSignResponse {
		t.Fatalf("sign reply = %d", body[0])
	}
	cA.close()

	cB := dialProxy(t, proxyPath)
	cB.send(sessionBindFrame())
	cB.recv()
	cB.send(signRequest(testKeyBlob, []byte("data"), 0))
	cB.recv()
	cB.close()

	want := "conn0:bind,conn0:sign,conn1:bind,conn1:sign"
	if got := strings.Join(agent.log(), ","); got != want {
		t.Errorf("agent log = %s, want %s (per-client upstreams)", got, want)
	}
}

// TestShutdownWithWedgedClient regression: the reader parks on a FULL
// response queue when the client never reads, and a channel send
// cannot be unblocked by closing sockets. The writer failing must wake
// the reader directly (the session teardown signal), or Close — and
// through it the supervisor's exit path — hangs forever.
func TestShutdownWithWedgedClient(t *testing.T) {
	t.Run("the disconnecting client itself", func(t *testing.T) {
		agent, agentPath := startFakeAgent(t)
		agent.mu.Lock()
		agent.fatList = true // one reply saturates the unread client socket
		agent.mu.Unlock()
		srv, proxyPath := startProxy(t, agentPath)

		c := dialProxy(t, proxyPath)
		for i := 0; i < 40; i++ { // never reads a byte back
			c.send([]byte{cmdRequestIdentities})
		}
		time.Sleep(300 * time.Millisecond) // queue full, reader parked, writer blocked
		// The client goes away mid-wedge: the blocked write fails, the
		// writer exits — and must wake the parked reader WITHOUT any
		// shutdown having happened. The session (and its upstream) then
		// ends on its own.
		c.close()
		waitFor(t, "the parked reader to notice the dead writer", func() bool {
			return agent.closedConns() >= 1
		})

		done := make(chan struct{})
		go func() { srv.Close(); close(done) }()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("Close hung on a client that never reads — the reader was not woken")
		}
	})

	t.Run("server shutdown while wedged", func(t *testing.T) {
		agent, agentPath := startFakeAgent(t)
		agent.mu.Lock()
		agent.fatList = true
		agent.mu.Unlock()
		srv, proxyPath := startProxy(t, agentPath)

		c := dialProxy(t, proxyPath)
		for i := 0; i < 40; i++ {
			c.send([]byte{cmdRequestIdentities})
		}
		time.Sleep(300 * time.Millisecond)

		done := make(chan struct{})
		go func() { srv.Close(); close(done) }()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("Close hung on a wedged client — the reader was not woken")
		}
		c.close()
	})
}

// TestShutdownWithBlockedLogSink regression: a blocked diagnostic sink
// (a backed-up stderr) must never gate request handling or shutdown —
// records are queued and dropped, not waited on.
func TestShutdownWithBlockedLogSink(t *testing.T) {
	_, agentPath := startFakeAgent(t)
	release := make(chan struct{})
	defer close(release)
	srv, proxyPath := startProxy(t, agentPath, func(c *Config) {
		c.Logf = func(string) { <-release } // every record parks the sink
	})

	c := dialProxy(t, proxyPath)
	defer c.close()
	// Refused requests log decisions on the handler path; the replies
	// must still arrive, and far more records than the queue holds must
	// not change that.
	for i := 0; i < 200; i++ {
		c.send([]byte{19}) // remove-all: refused locally
	}
	for i := 0; i < 8; i++ {
		c.recvFailure()
	}

	done := make(chan struct{})
	go func() { srv.Close(); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Close hung on a blocked log sink")
	}
}

func TestUpstreamBreakClosesClient(t *testing.T) {
	agent, agentPath := startFakeAgent(t)
	agent.mu.Lock()
	agent.breakAfterBind = true
	agent.mu.Unlock()
	_, proxyPath := startProxy(t, agentPath)

	c := dialProxy(t, proxyPath)
	c.send(sessionBindFrame())
	c.recv()
	if !c.closedWithin(2 * time.Second) {
		t.Fatal("the client connection stayed open after its upstream broke")
	}
	c.close()

	// A fresh client gets a fresh upstream and works.
	c2 := dialProxy(t, proxyPath)
	c2.send([]byte{cmdRequestIdentities})
	if body := c2.recv(); body[0] != ansIdentities {
		t.Fatalf("fresh client after a broken upstream: %d", body[0])
	}
	c2.close()
}

// ------------------------------------------------------------ signing slot ---

func TestSignSlotNoConfirm(t *testing.T) {
	t.Run("second sign fails while the first waits for the agent", func(t *testing.T) {
		agent, agentPath := startFakeAgent(t)
		agent.mu.Lock()
		agent.signGate = make(chan struct{})
		agent.mu.Unlock()
		_, proxyPath := startProxy(t, agentPath)

		c := dialProxy(t, proxyPath)
		defer c.close()
		c.send(signRequest(testKeyBlob, []byte("a"), 0)) // committed, held upstream
		c.send(signRequest(testKeyBlob, []byte("b"), 0)) // collides
		waitFor(t, "the first sign to reach the agent", func() bool {
			return agent.count("sign") == 1
		})
		agent.release()

		if body := c.recv(); body[0] != ansSignResponse {
			t.Fatalf("first reply type = %d, want the real signature", body[0])
		}
		c.recvFailure() // the second: refused
		if got := agent.count("sign"); got != 1 {
			t.Errorf("upstream sign count = %d, want exactly 1", got)
		}
	})

	t.Run("the same collision on two sockets", func(t *testing.T) {
		agent, agentPath := startFakeAgent(t)
		agent.mu.Lock()
		agent.signGate = make(chan struct{})
		agent.mu.Unlock()
		_, proxyPath := startProxy(t, agentPath)

		cA := dialProxy(t, proxyPath)
		cA.send(signRequest(testKeyBlob, []byte("a"), 0))
		waitFor(t, "the first sign to reach the agent", func() bool {
			return agent.count("sign") == 1
		})
		cB := dialProxy(t, proxyPath)
		cB.send(signRequest(testKeyBlob, []byte("b"), 0))
		cB.recvFailure()
		agent.release()
		if body := cA.recv(); body[0] != ansSignResponse {
			t.Fatalf("first reply type = %d", body[0])
		}
		cA.close()
		cB.close()
		if got := agent.count("sign"); got != 1 {
			t.Errorf("upstream sign count = %d, want exactly 1", got)
		}
	})

	t.Run("responses stay in request order on one socket", func(t *testing.T) {
		agent, agentPath := startFakeAgent(t)
		agent.mu.Lock()
		agent.signGate = make(chan struct{})
		agent.mu.Unlock()
		_, proxyPath := startProxy(t, agentPath)

		c := dialProxy(t, proxyPath)
		defer c.close()
		c.send(signRequest(testKeyBlob, []byte("a"), 0)) // held
		c.send(signRequest(testKeyBlob, []byte("b"), 0)) // fails instantly...
		c.send([]byte{cmdRequestIdentities})             // ...behind a held sign
		waitFor(t, "the sign to reach the agent", func() bool {
			return agent.count("sign") == 1
		})
		agent.release()
		if body := c.recv(); body[0] != ansSignResponse {
			t.Fatalf("reply 1 type = %d, want the signature (order!)", body[0])
		}
		c.recvFailure()
		if body := c.recv(); body[0] != ansIdentities {
			t.Fatalf("reply 3 type = %d, want identities", body[0])
		}
	})

	t.Run("listing does not contend for the slot", func(t *testing.T) {
		agent, agentPath := startFakeAgent(t)
		agent.mu.Lock()
		agent.signGate = make(chan struct{})
		agent.mu.Unlock()
		_, proxyPath := startProxy(t, agentPath)

		cA := dialProxy(t, proxyPath)
		cA.send(signRequest(testKeyBlob, []byte("a"), 0))
		waitFor(t, "the sign to reach the agent", func() bool {
			return agent.count("sign") == 1
		})
		cB := dialProxy(t, proxyPath)
		cB.send([]byte{cmdRequestIdentities})
		if body := cB.recv(); body[0] != ansIdentities {
			t.Fatalf("listing behind a held sign: %d", body[0])
		}
		agent.release()
		cA.recv()
		cA.close()
		cB.close()
	})

	t.Run("the slot frees after completion", func(t *testing.T) {
		_, agentPath := startFakeAgent(t)
		_, proxyPath := startProxy(t, agentPath)
		c := dialProxy(t, proxyPath)
		defer c.close()
		c.send(signRequest(testKeyBlob, []byte("a"), 0))
		if body := c.recv(); body[0] != ansSignResponse {
			t.Fatalf("first sign: %d", body[0])
		}
		c.send(signRequest(testKeyBlob, []byte("b"), 0))
		if body := c.recv(); body[0] != ansSignResponse {
			t.Fatalf("second sign after a completed first: %d", body[0])
		}
	})
}

// -------------------------------------------------------------- server ---

func TestServerClose(t *testing.T) {
	_, agentPath := startFakeAgent(t)
	srv, proxyPath := startProxy(t, agentPath)
	c := dialProxy(t, proxyPath)
	c.send([]byte{cmdRequestIdentities})
	if body := c.recv(); body[0] != ansIdentities {
		t.Fatalf("reply = %d", body[0])
	}
	if err := srv.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	if err := srv.Close(); err != nil {
		t.Fatalf("second close: %v", err)
	}
	if !c.closedWithin(2 * time.Second) {
		t.Fatal("client connection stayed open after server close")
	}
	c.close()
}

func TestListenRequiresUpstream(t *testing.T) {
	dir := shortDir(t, "sshpx2.")
	if _, err := Listen(filepath.Join(dir, "x.sock"), Config{}); err == nil {
		t.Fatal("Listen without an upstream must fail")
	}
}

// TestWatcherFailClosed pins the hangup watcher's fail-closed contract:
// a session whose watcher cannot operate must END, not continue blind.
// With the reader parked on a full frame backlog nothing else could
// ever observe a disconnect — the EOF is queued behind the client's
// own frames — so an approval could commit for a client that already
// left. Only the session itself closing prevents that.
func TestWatcherFailClosed(t *testing.T) {
	t.Run("epoll setup failure closes the session", func(t *testing.T) {
		agent, agentPath := startFakeAgent(t)
		// The seam is written BEFORE the proxy starts, so every
		// goroutine the server creates inherits it; the restore runs
		// only after Close has joined them.
		orig := epollCreate
		epollCreate = func(int) (int, error) { return -1, errors.New("forced: fd exhaustion") }
		srv, proxyPath := startProxy(t, agentPath)
		defer func() { srv.Close(); epollCreate = orig }()

		c := dialProxy(t, proxyPath)
		// Nothing is sent: a healthy session would sit in a silent
		// blocking read; the unwatchable one must close by itself.
		if !c.closedWithin(3 * time.Second) {
			t.Fatal("session stayed open without hangup detection — it must fail closed, not run blind")
		}
		if got := agent.count("list"); got != 0 {
			t.Errorf("upstream list count = %d, want 0 (nothing may be served)", got)
		}
	})

	t.Run("epoll monitoring failure closes the session", func(t *testing.T) {
		agent, agentPath := startFakeAgent(t)
		// The seam is written BEFORE the proxy starts (every server
		// goroutine then inherits it) and restored only after Close
		// has joined them.
		orig := epollWait
		epollWait = func(epfd int, events []syscall.EpollEvent, msec int) (int, error) {
			if n, err := syscall.EpollWait(epfd, events, msec); n > 0 || err != nil {
				return n, err // real hangups and errors pass through
			}
			return 0, errors.New("forced: monitoring failure") // first timeout fails
		}
		srv, proxyPath := startProxy(t, agentPath)
		defer func() { srv.Close(); epollWait = orig }()

		c := dialProxy(t, proxyPath)
		if !c.closedWithin(3 * time.Second) {
			t.Fatal("session stayed open after a watcher monitoring failure — it must fail closed, not run blind")
		}
		if got := agent.count("list"); got != 0 {
			t.Errorf("upstream list count = %d, want 0 (nothing may be served)", got)
		}
	})

	t.Run("an unwatchable connection closes the session", func(t *testing.T) {
		agent, agentPath := startFakeAgent(t)
		srv, _ := startProxy(t, agentPath)
		if got := agent.count("list"); got != 0 {
			t.Fatalf("precondition: unexpected agent activity (%d)", got)
		}

		// net.Pipe conns do not implement syscall.Conn — the watcher's
		// very first check. Injected straight into serveClient: the
		// accept loop only ever yields real Unix conns, but the
		// fail-closed rule must hold for any conn regardless.
		a, b := net.Pipe()
		go srv.p.serveClient(a)
		defer b.Close()
		_ = b.SetReadDeadline(time.Now().Add(3 * time.Second))
		if _, err := b.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
			t.Fatalf("read = %v, want EOF — the session must close, not sit blind", err)
		}
	})
}
