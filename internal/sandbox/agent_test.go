package sandbox

// --ssh-agent supervisor tests: the filtering agent proxy (internal/
// sshagent) starts at $WORK/agent.sock before the launch, the spec
// mounts THAT (never the real host agent path) at /run/ssh-agent.sock,
// a client speaking the agent protocol through it reaches the fake
// host agent, and --ssh-agent-confirm resolves its helper from the
// HOST environment (sandbox --env values never leak into it) and
// cancels pending dialogs when the sandbox exits.

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"sbox/internal/cliutil"
)

// ---------------------------------------------------------------- mini agent ---

// Agent protocol message types used here (RFC 9987).
const (
	miniFailure    = 5
	miniList       = 11
	miniIdentities = 12
	miniSign       = 13
	miniSignature  = 14
)

// miniKey is a stand-in key blob the fake agent lists.
var miniKey = append([]byte{0, 0, 0, 11}, []byte("ssh-ed25519")...)

// startMiniAgent runs a minimal host agent on a short-path Unix socket:
// it answers identity listing and signing, and records every frame it
// received (per connection) for assertions. signGate, when non-nil,
// holds sign replies (a token touch).
type miniAgent struct {
	t        *testing.T
	ln       net.Listener
	mu       sync.Mutex
	conns    []net.Conn
	frames   []string
	signGate chan struct{}
}

func startMiniAgent(t *testing.T) *miniAgent {
	t.Helper()
	dir, err := os.MkdirTemp("", "sboxag.")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	path := filepath.Join(dir, "agent.sock")
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatalf("mini agent listen: %v", err)
	}
	a := &miniAgent{t: t, ln: ln}
	t.Cleanup(func() { ln.Close() })
	go a.accept()
	return a
}

func (a *miniAgent) accept() {
	for {
		conn, err := a.ln.Accept()
		if err != nil {
			return
		}
		a.mu.Lock()
		a.conns = append(a.conns, conn)
		gate := a.signGate
		a.mu.Unlock()
		go a.serve(conn, gate)
	}
}

func (a *miniAgent) serve(conn net.Conn, gate chan struct{}) {
	defer conn.Close()
	for {
		body, err := miniReadFrame(conn)
		if err != nil {
			return
		}
		a.mu.Lock()
		a.frames = append(a.frames, miniKind(body))
		g := gate
		a.mu.Unlock()
		var reply []byte
		switch body[0] {
		case miniList:
			reply = miniPutString([]byte{miniIdentities}, miniKey)
			reply = miniPutU32(reply, 1)
			reply = miniPutString(reply, []byte("mini key"))
		case miniSign:
			if g != nil {
				<-g
			}
			reply = miniPutString([]byte{miniSignature}, []byte("mini-signature"))
		default:
			reply = []byte{miniFailure}
		}
		if err := miniWriteFrame(conn, reply); err != nil {
			return
		}
	}
}

func (a *miniAgent) releaseSign() {
	a.mu.Lock()
	g := a.signGate
	a.mu.Unlock()
	if g != nil {
		g <- struct{}{}
	}
}

func (a *miniAgent) log() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]string(nil), a.frames...)
}

func miniKind(body []byte) string {
	switch body[0] {
	case miniList:
		return "list"
	case miniSign:
		return "sign"
	default:
		return "denied"
	}
}

func miniReadFrame(c net.Conn) ([]byte, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(c, hdr[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(hdr[:])
	if n == 0 || n > 1<<20 {
		return nil, errors.New("bad frame")
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(c, buf); err != nil {
		return nil, err
	}
	return buf, nil
}

func miniWriteFrame(c net.Conn, body []byte) error {
	buf := make([]byte, 4+len(body))
	binary.BigEndian.PutUint32(buf, uint32(len(body)))
	copy(buf[4:], body)
	_, err := c.Write(buf)
	return err
}

func miniPutString(b, s []byte) []byte {
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(s)))
	b = append(b, hdr[:]...)
	return append(b, s...)
}

func miniPutU32(b []byte, v uint32) []byte {
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], v)
	return append(b, hdr[:]...)
}

// miniSignRequest builds an SSH_AGENTC_SIGN_REQUEST body for miniKey.
func miniSignRequest() []byte {
	b := []byte{miniSign}
	b = miniPutString(b, miniKey)
	b = miniPutString(b, []byte("data"))
	return miniPutU32(b, 0)
}

// agentClient is a test client for the proxy socket.
type agentClient struct {
	t *testing.T
	c net.Conn
}

func dialAgent(t *testing.T, path string) *agentClient {
	t.Helper()
	c, err := net.Dial("unix", path)
	if err != nil {
		t.Fatalf("dial %s: %v", path, err)
	}
	return &agentClient{t: t, c: c}
}

func (a *agentClient) send(body []byte) {
	a.t.Helper()
	if err := miniWriteFrame(a.c, body); err != nil {
		a.t.Fatalf("send: %v", err)
	}
}

func (a *agentClient) recv() []byte {
	a.t.Helper()
	_ = a.c.SetReadDeadline(time.Now().Add(5 * time.Second))
	body, err := miniReadFrame(a.c)
	if err != nil {
		a.t.Fatalf("recv: %v", err)
	}
	return body
}

func (a *agentClient) close() { _ = a.c.Close() }

// proxyAgentPath finds the agent proxy socket path the spec mounts at
// /run/ssh-agent.sock.
func proxyAgentPath(t *testing.T, ops []Op) string {
	t.Helper()
	for _, op := range ops {
		if m, ok := op.(Mount); ok && m.Dst == "/run/ssh-agent.sock" {
			if m.RW || m.FD != nil {
				t.Fatalf("agent mount must be read-only and path-based: %+v", m)
			}
			return m.Src
		}
	}
	t.Fatal("no /run/ssh-agent.sock mount in the spec")
	return ""
}

// withAgentClient runs fn with a live proxy client while the provider
// builds the spec (the proxy is up before BuildSpec runs).
func withAgentClient(t *testing.T, fp *fakeProvider, fn func(c *agentClient)) {
	t.Helper()
	inner := fp.build
	fp.build = func(spec *Spec) (*Launch, error) {
		var launch *Launch
		var err error
		if inner != nil {
			launch, err = inner(spec)
		} else {
			launch, err = &Launch{Bin: fp.bin}, nil
		}
		if err != nil {
			return launch, err
		}
		c := dialAgent(t, proxyAgentPath(t, spec.Ops))
		defer c.close()
		fn(c)
		return launch, nil
	}
}

// ------------------------------------------------------------ the tests ---

func TestSupervisorSSHAgentProxy(t *testing.T) {
	for _, net := range []bool{false, true} {
		name := "isolated-network"
		if net {
			name = "--net"
		}
		t.Run(name, func(t *testing.T) {
			agent := startMiniAgent(t)
			sup, fp, _ := newTestSupervisor(t)
			t.Setenv("SSH_AUTH_SOCK", agent.ln.Addr().String())
			sup.Opts.SSHAgent = true
			sup.Opts.Net = net

			withAgentClient(t, fp, func(c *agentClient) {
				// Listing is forwarded and answered.
				c.send([]byte{miniList})
				if body := c.recv(); body[0] != miniIdentities {
					t.Fatalf("list reply = %d", body[0])
				}
				// A state-changing operation is refused locally.
				c.send([]byte{19})
				if body := c.recv(); body[0] != miniFailure {
					t.Fatalf("remove-all reply = %d, want local FAILURE", body[0])
				}
				// Signing passes through.
				c.send(miniSignRequest())
				if body := c.recv(); body[0] != miniSignature {
					t.Fatalf("sign reply = %d", body[0])
				}
			})

			if rc := sup.Run(); rc != 42 {
				t.Fatalf("rc = %d", rc)
			}
			if got := strings.Join(agent.log(), ","); got != "list,sign" {
				t.Errorf("agent saw %s, want list,sign only", got)
			}
			// The spec never mounts the real host agent path.
			for _, op := range fp.specs[0].Ops {
				if m, ok := op.(Mount); ok && m.Src == agent.ln.Addr().String() {
					t.Errorf("the REAL agent path %s is mounted into the sandbox", m.Src)
				}
			}
			found := false
			for _, op := range fp.specs[0].Ops {
				if s, ok := op.(Setenv); ok && s.Name == "SSH_AUTH_SOCK" &&
					s.Value == "/run/ssh-agent.sock" {
					found = true
				}
			}
			if !found {
				t.Error("SSH_AUTH_SOCK is not preset to /run/ssh-agent.sock")
			}
		})
	}
}

func TestSupervisorSSHAgentFailedLaunchCleansUp(t *testing.T) {
	agent := startMiniAgent(t)
	sup, fp, root := newTestSupervisor(t)
	t.Setenv("SSH_AUTH_SOCK", agent.ln.Addr().String())
	sup.Opts.SSHAgent = true
	// A backend that fails to spawn: the agent proxy is already up, and
	// the teardown must remove $WORK (socket included) without hanging.
	fp.bin = filepath.Join(root, "no-such-backend")
	var notes []string
	sup.Warn = func(w string) { notes = append(notes, w) }

	done := make(chan int, 1)
	go func() { done <- sup.Run() }()
	select {
	case rc := <-done:
		if rc != 1 {
			t.Fatalf("rc = %d, want 1", rc)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Run hung on the agent proxy teardown")
	}
	requireEmptyDir(t, filepath.Join(root, "tmp"))
	found := false
	for _, n := range notes {
		if strings.Contains(n, "cannot start the sandbox") {
			found = true
		}
	}
	if !found {
		t.Errorf("no spawn-failure note: %v", notes)
	}
}

func TestSupervisorSSHAgentConfirm(t *testing.T) {
	t.Run("missing helper fails the launch", func(t *testing.T) {
		agent := startMiniAgent(t)
		sup, fp, _ := newTestSupervisor(t)
		t.Setenv("SSH_AUTH_SOCK", agent.ln.Addr().String())
		sup.Opts.SSHAgentConfirm = true
		t.Setenv("SSH_ASKPASS", "/nonexistent/askpass")
		var notes []string
		sup.Warn = func(w string) { notes = append(notes, w) }

		if rc := sup.Run(); rc != 1 {
			t.Fatalf("rc = %d, want 1", rc)
		}
		found := false
		for _, n := range notes {
			if strings.Contains(n, "--ssh-agent-confirm") && strings.Contains(n, "SSH_ASKPASS") {
				found = true
			}
		}
		if !found {
			t.Errorf("notes = %v, want the missing-helper failure", notes)
		}
		if len(fp.specs) != 0 {
			t.Error("the provider must never see a spec")
		}
	})

	t.Run("helper approval signs; sandbox --env never reaches it", func(t *testing.T) {
		agent := startMiniAgent(t)
		sup, fp, _ := newTestSupervisor(t)
		t.Setenv("SSH_AUTH_SOCK", agent.ln.Addr().String())
		dir, err := os.MkdirTemp("", "sboxcf.")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { os.RemoveAll(dir) })
		helper := filepath.Join(dir, "askpass")
		script := "#!/bin/sh\n" +
			"printf '%s\\n' \"$1\" > " + shellQuoteSup(filepath.Join(dir, "prompt")) + "\n" +
			"env > " + shellQuoteSup(filepath.Join(dir, "env")) + "\n" +
			"exit 0\n"
		if err := os.WriteFile(helper, []byte(script), 0o755); err != nil {
			t.Fatal(err)
		}
		t.Setenv("SSH_ASKPASS", helper)
		t.Setenv("HOST_MARKER", "host-side")
		sup.Opts.SSHAgentConfirm = true // implies SSHAgent
		sup.Opts.Env = []cliutil.EnvVar{
			{Name: "SSH_ASKPASS", Value: "/bogus/leak"},
			{Name: "SANDBOX_MARKER", Value: "sandbox-side"},
		}

		withAgentClient(t, fp, func(c *agentClient) {
			c.send(miniSignRequest())
			if body := c.recv(); body[0] != miniSignature {
				t.Fatalf("approved sign reply = %d, want the signature", body[0])
			}
		})

		if rc := sup.Run(); rc != 42 {
			t.Fatalf("rc = %d", rc)
		}
		if got := strings.Join(agent.log(), ","); got != "sign" {
			t.Errorf("agent saw %s, want one sign", got)
		}
		env, err := os.ReadFile(filepath.Join(dir, "env"))
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(env), "/bogus/leak") || strings.Contains(string(env), "sandbox-side") {
			t.Errorf("a sandbox --env value leaked into the helper environment:\n%s", string(env))
		}
		if !strings.Contains(string(env), "SSH_ASKPASS_PROMPT=confirm\n") {
			t.Errorf("SSH_ASKPASS_PROMPT=confirm missing:\n%s", string(env))
		}
		if !strings.Contains(string(env), "HOST_MARKER=host-side\n") {
			t.Errorf("the host environment did not reach the helper:\n%s", string(env))
		}
		prompt, err := os.ReadFile(filepath.Join(dir, "prompt"))
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(prompt), "SHA256:") ||
			!strings.HasPrefix(string(prompt), "Allow this sbox session to sign once with key SHA256:") {
			t.Errorf("helper prompt = %q", string(prompt))
		}
	})

	t.Run("observed child exit cancels a pending approval", func(t *testing.T) {
		agent := startMiniAgent(t)
		sup, fp, _ := newTestSupervisor(t)
		t.Setenv("SSH_AUTH_SOCK", agent.ln.Addr().String())
		dir, err := os.MkdirTemp("", "sboxcx.")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { os.RemoveAll(dir) })
		// The helper blocks forever: only a kill (the sandbox exited)
		// can end it, and then "done" is never written.
		helper := filepath.Join(dir, "askpass")
		script := "#!/bin/sh\n" +
			"touch " + shellQuoteSup(filepath.Join(dir, "started")) + "\n" +
			"sleep 30\n" +
			"touch " + shellQuoteSup(filepath.Join(dir, "done")) + "\n" +
			"exit 0\n"
		if err := os.WriteFile(helper, []byte(script), 0o755); err != nil {
			t.Fatal(err)
		}
		t.Setenv("SSH_ASKPASS", helper)

		sup.Opts.SSHAgentConfirm = true

		// A sign is requested and blocks in the approval dialog; the
		// client connection is left open on purpose (the response never
		// arrives).
		var client *agentClient
		inner := fp.build
		fp.build = func(spec *Spec) (*Launch, error) {
			launch, lerr := &Launch{Bin: fp.bin}, error(nil)
			if inner != nil {
				launch, lerr = inner(spec)
			}
			if lerr != nil {
				return launch, lerr
			}
			client = dialAgent(t, proxyAgentPath(t, spec.Ops))
			client.send(miniSignRequest())
			return launch, nil
		}
		t.Cleanup(func() {
			if client != nil {
				client.close()
			}
		})

		if rc := sup.Run(); rc != 42 {
			t.Fatalf("rc = %d", rc)
		}
		if _, err := os.Stat(filepath.Join(dir, "done")); err == nil {
			t.Error("the helper ran to completion — the exit did not cancel the approval")
		}
		if got := strings.Join(agent.log(), ","); got != "" {
			t.Errorf("agent saw %s, want nothing signed", got)
		}
	})
}

// shellQuoteSup single-quotes s for /bin/sh.
func shellQuoteSup(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}
