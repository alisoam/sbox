package sshagent

// Approval and collision semantics (--ssh-agent-confirm): one signing
// slot per proxy, host askpass approval before commitment, cancellation
// on collision/disconnect/shutdown, and the late-success regression
// (a helper that reports success after cancellation is discarded).

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

func fileExists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

// helperPID reads the fake helper's recorded pid (0 when absent).
func helperPID(dir string) int {
	b, err := os.ReadFile(filepath.Join(dir, "pid"))
	if err != nil {
		return 0
	}
	n, err := strconv.Atoi(strings.TrimSpace(string(b)))
	if err != nil {
		return 0
	}
	return n
}

// procAlive reports whether the process is still running (Linux /proc).
func procAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	return fileExists(fmt.Sprintf("/proc/%d", pid))
}

func confirmCfg(helper, dir string, timeout time.Duration) func(*Config) {
	return func(c *Config) {
		c.Confirm = &ConfirmConfig{
			Helper:  helper,
			Env:     []string{"SSH_ASKPASS=" + helper, "HOME=/home/tester"},
			Dir:     dir,
			Timeout: timeout,
		}
	}
}

func TestConfirmApproval(t *testing.T) {
	t.Run("approved sign is forwarded and answered", func(t *testing.T) {
		agent, agentPath := startFakeAgent(t)
		dir := shortDir(t, "sshcf.")
		helper := writeHelper(t, dir, helperApprove)
		_, proxyPath := startProxy(t, agentPath, confirmCfg(helper, dir, 0))

		c := dialProxy(t, proxyPath)
		defer c.close()
		c.send(signRequest(testKeyBlob, []byte("data"), 0))
		if body := c.recv(); body[0] != ansSignResponse {
			t.Fatalf("reply type = %d, want the signature", body[0])
		}
		if got := agent.count("sign"); got != 1 {
			t.Errorf("upstream sign count = %d, want 1", got)
		}
	})

	t.Run("denied sign stays local and frees the slot", func(t *testing.T) {
		agent, agentPath := startFakeAgent(t)
		dir := shortDir(t, "sshcf.")
		helper := writeHelper(t, dir, helperDeny)
		_, proxyPath := startProxy(t, agentPath, confirmCfg(helper, dir, 0))

		c := dialProxy(t, proxyPath)
		defer c.close()
		c.send(signRequest(testKeyBlob, []byte("data"), 0))
		c.recvFailure()
		// The helper script is re-read per invocation: rewrite it to
		// approve and a FRESH sign must succeed (the slot was released).
		writeHelper(t, dir, helperApprove)
		c.send(signRequest(testKeyBlob, []byte("data"), 0))
		if body := c.recv(); body[0] != ansSignResponse {
			t.Fatalf("sign after denial: type = %d (slot not released?)", body[0])
		}
		if got := agent.count("sign"); got != 1 {
			t.Errorf("upstream sign count = %d, want 1 (only the approved one)", got)
		}
	})

	t.Run("a failing helper denies", func(t *testing.T) {
		agent, agentPath := startFakeAgent(t)
		_, proxyPath := startProxy(t, agentPath, confirmCfg("/nonexistent/askpass", "", 0))
		c := dialProxy(t, proxyPath)
		defer c.close()
		c.send(signRequest(testKeyBlob, []byte("data"), 0))
		c.recvFailure()
		if got := agent.count("sign"); got != 0 {
			t.Errorf("upstream sign count = %d, want 0", got)
		}
	})

	t.Run("timeout denies, kills the helper and frees the slot", func(t *testing.T) {
		agent, agentPath := startFakeAgent(t)
		dir := shortDir(t, "sshcf.")
		helper := writeHelper(t, dir, gateHelper(dir)) // waits for "go", forever
		_, proxyPath := startProxy(t, agentPath, confirmCfg(helper, dir, 200*time.Millisecond))

		c := dialProxy(t, proxyPath)
		defer c.close()
		start := time.Now()
		c.send(signRequest(testKeyBlob, []byte("data"), 0))
		c.recvFailure()
		if elapsed := time.Since(start); elapsed > 5*time.Second {
			t.Fatalf("denial took %v — the timeout did not bound the approval", elapsed)
		}
		if got := agent.count("sign"); got != 0 {
			t.Errorf("upstream sign count = %d, want 0", got)
		}
		// The helper was killed (never reached "done") and the slot is
		// free: a fresh sign with an approving helper succeeds.
		writeHelper(t, dir, helperApprove)
		c.send(signRequest(testKeyBlob, []byte("data"), 0))
		if body := c.recv(); body[0] != ansSignResponse {
			t.Fatalf("sign after timeout: type = %d (slot not released?)", body[0])
		}
	})

	t.Run("collision during approval fails both and cancels the dialog", func(t *testing.T) {
		agent, agentPath := startFakeAgent(t)
		dir := shortDir(t, "sshcf.")
		helper := writeHelper(t, dir, gateHelper(dir))
		_, proxyPath := startProxy(t, agentPath, confirmCfg(helper, dir, 30*time.Second))

		c := dialProxy(t, proxyPath)
		defer c.close()
		c.send(signRequest(testKeyBlob, []byte("a"), 0)) // enters approval
		waitFor(t, "the helper to start", func() bool { return fileExists(filepath.Join(dir, "started")) })
		c.send(signRequest(testKeyBlob, []byte("b"), 0)) // cancels it
		c.recvFailure()                                  // the first request fails locally
		c.recvFailure()                                  // and so does the second
		if got := agent.count("sign"); got != 0 {
			t.Errorf("upstream sign count = %d, want 0 (nothing may be signed)", got)
		}
		// The dialog was dismissed before "go": the helper died without
		// writing "done".
		time.Sleep(200 * time.Millisecond) // the kill is async w.r.t. the replies
		if fileExists(filepath.Join(dir, "done")) {
			t.Error("the canceled helper ran to completion instead of being killed")
		}
		// The slot is free again after the cleanup.
		writeHelper(t, dir, helperApprove)
		c.send(signRequest(testKeyBlob, []byte("c"), 0))
		if body := c.recv(); body[0] != ansSignResponse {
			t.Fatalf("sign after a canceled approval: type = %d (slot stuck in cleaning?)", body[0])
		}
	})

	t.Run("collision during approval on two sockets", func(t *testing.T) {
		agent, agentPath := startFakeAgent(t)
		dir := shortDir(t, "sshcf.")
		helper := writeHelper(t, dir, gateHelper(dir))
		_, proxyPath := startProxy(t, agentPath, confirmCfg(helper, dir, 30*time.Second))

		cA := dialProxy(t, proxyPath)
		cA.send(signRequest(testKeyBlob, []byte("a"), 0))
		waitFor(t, "the helper to start", func() bool { return fileExists(filepath.Join(dir, "started")) })
		cB := dialProxy(t, proxyPath)
		cB.send(signRequest(testKeyBlob, []byte("b"), 0))
		cA.recvFailure()
		cB.recvFailure()
		if got := agent.count("sign"); got != 0 {
			t.Errorf("upstream sign count = %d, want 0", got)
		}
		cA.close()
		cB.close()
	})

	t.Run("late helper success is discarded", func(t *testing.T) {
		agent, agentPath := startFakeAgent(t)
		_, proxyPath := startProxy(t, agentPath, func(c *Config) {
			c.Confirm = &ConfirmConfig{Helper: "/unused", Timeout: time.Minute}
		})

		// Deterministically interpose the helper: it parks until the
		// test's barrier and then UNCONDITIONALLY reports success —
		// after the collision has already canceled the request. (A
		// helper that honored ctx cancellation would exit with an error
		// before the barrier and merely exercise ordinary denial; a
		// SIGKILLed real helper never reports success at all, so the
		// success-after-cancel path cannot be scheduled with scripts.)
		orig := runConfirmHelper
		defer func() { runConfirmHelper = orig }()
		entered := make(chan struct{}, 1)
		late := make(chan struct{})
		release := sync.OnceFunc(func() { close(late) })
		defer release() // a failed assertion must not wedge cleanup
		runConfirmHelper = func(ctx context.Context, cfg *ConfirmConfig, key []byte) error {
			entered <- struct{}{}
			<-late // ignore ctx: the success arrives after the cancel
			return nil
		}

		cA := dialProxy(t, proxyPath)
		cA.send(signRequest(testKeyBlob, []byte("a"), 0))
		<-entered
		cB := dialProxy(t, proxyPath)
		cB.send(signRequest(testKeyBlob, []byte("b"), 0))
		cB.recvFailure() // collision: the approval is canceled
		release()        // only now the "helper" reports success
		cA.recvFailure() // the late success is discarded: unsigned
		if got := agent.count("sign"); got != 0 {
			t.Errorf("upstream sign count = %d, want 0 — a late helper success signed", got)
		}
		cA.close()
		cB.close()
	})

	t.Run("malformed sign cannot cancel a pending approval", func(t *testing.T) {
		agent, agentPath := startFakeAgent(t)
		dir := shortDir(t, "sshcf.")
		helper := writeHelper(t, dir, gateHelper(dir))
		_, proxyPath := startProxy(t, agentPath, confirmCfg(helper, dir, 30*time.Second))

		cA := dialProxy(t, proxyPath)
		cA.send(signRequest(testKeyBlob, []byte("a"), 0))
		waitFor(t, "the helper to start", func() bool { return fileExists(filepath.Join(dir, "started")) })

		cB := dialProxy(t, proxyPath)
		cB.send(append(signRequest(testKeyBlob, []byte("b"), 0), 0)) // trailing byte
		cB.recvFailure()                                             // malformed: refused locally
		cB.close()

		// The approval is still pending and still valid.
		releaseGate(t, dir)
		if body := cA.recv(); body[0] != ansSignResponse {
			t.Fatalf("approved sign after a malformed neighbor: type = %d", body[0])
		}
		if got := agent.count("sign"); got != 1 {
			t.Errorf("upstream sign count = %d, want 1", got)
		}
		cA.close()
	})

	t.Run("client disconnect cancels its pending dialog", func(t *testing.T) {
		agent, agentPath := startFakeAgent(t)
		dir := shortDir(t, "sshcf.")
		helper := writeHelper(t, dir, gateHelper(dir))
		_, proxyPath := startProxy(t, agentPath, confirmCfg(helper, dir, 30*time.Second))

		cA := dialProxy(t, proxyPath)
		cA.send(signRequest(testKeyBlob, []byte("a"), 0))
		waitFor(t, "the helper to start", func() bool { return fileExists(filepath.Join(dir, "started")) })
		cA.close() // the client went away: the dialog must be dismissed
		time.Sleep(100 * time.Millisecond)

		// The slot is free (the canceled request released it during
		// cleanup) and the helper was killed, never reaching "done".
		writeHelper(t, dir, helperApprove)
		cB := dialProxy(t, proxyPath)
		cB.send(signRequest(testKeyBlob, []byte("b"), 0))
		if body := cB.recv(); body[0] != ansSignResponse {
			t.Fatalf("sign after a disconnected approver: type = %d (slot not released?)", body[0])
		}
		if fileExists(filepath.Join(dir, "done")) {
			t.Error("the canceled helper ran to completion instead of being killed")
		}
		if got := agent.count("sign"); got != 1 {
			t.Errorf("upstream sign count = %d, want 1", got)
		}
		cB.close()
	})

	t.Run("sandbox exit cancels pending dialogs", func(t *testing.T) {
		agent, agentPath := startFakeAgent(t)
		dir := shortDir(t, "sshcf.")
		helper := writeHelper(t, dir, gateHelper(dir))
		srv, proxyPath := startProxy(t, agentPath, confirmCfg(helper, dir, 30*time.Second))

		c := dialProxy(t, proxyPath)
		c.send(signRequest(testKeyBlob, []byte("a"), 0))
		waitFor(t, "the helper to start", func() bool { return fileExists(filepath.Join(dir, "started")) })

		done := make(chan struct{})
		go func() { srv.Close(); close(done) }()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("Close blocked on the pending approval")
		}
		if !c.closedWithin(2 * time.Second) {
			t.Error("the client connection stayed open after server close")
		}
		c.close()
		if got := agent.count("sign"); got != 0 {
			t.Errorf("upstream sign count = %d, want 0", got)
		}
		time.Sleep(200 * time.Millisecond)
		if fileExists(filepath.Join(dir, "done")) {
			t.Error("the canceled helper ran to completion instead of being killed")
		}
	})

	t.Run("the default timeout bounds an unattended dialog", func(t *testing.T) {
		// The CLI passes Timeout: 0; Listen must substitute the default
		// so an unattended dialog cannot hold the signing slot forever.
		old := DefaultConfirmTimeout
		DefaultConfirmTimeout = 300 * time.Millisecond
		defer func() { DefaultConfirmTimeout = old }()

		agent, agentPath := startFakeAgent(t)
		dir := shortDir(t, "sshdt.")
		helper := writeHelper(t, dir, gateHelper(dir)) // never approves
		_, proxyPath := startProxy(t, agentPath, func(c *Config) {
			c.Confirm = &ConfirmConfig{Helper: helper, Dir: dir} // Timeout: 0
		})

		c := dialProxy(t, proxyPath)
		defer c.close()
		start := time.Now()
		c.send(signRequest(testKeyBlob, []byte("data"), 0))
		c.recvFailure()
		if elapsed := time.Since(start); elapsed > 5*time.Second {
			t.Fatalf("denial took %v — the default timeout was not applied", elapsed)
		}
		if got := agent.count("sign"); got != 0 {
			t.Errorf("upstream sign count = %d, want 0", got)
		}
		if fileExists(filepath.Join(dir, "done")) {
			t.Error("the timed-out helper ran to completion instead of being killed")
		}
	})

	t.Run("two proxies over one agent are independent", func(t *testing.T) {
		agent, agentPath := startFakeAgent(t)
		dirA := shortDir(t, "sshia.")
		helperA := writeHelper(t, dirA, gateHelper(dirA))
		dirB := shortDir(t, "sshib.")
		helperB := writeHelper(t, dirB, helperApprove)
		_, proxyA := startProxy(t, agentPath, confirmCfg(helperA, dirA, 30*time.Second))
		_, proxyB := startProxy(t, agentPath, confirmCfg(helperB, dirB, 30*time.Second))

		// Proxy A holds a pending approval; proxy B signs fine.
		cA := dialProxy(t, proxyA)
		cA.send(signRequest(testKeyBlob, []byte("a"), 0))
		waitFor(t, "helper A to start", func() bool { return fileExists(filepath.Join(dirA, "started")) })
		cB := dialProxy(t, proxyB)
		cB.send(signRequest(testKeyBlob, []byte("b"), 0))
		if body := cB.recv(); body[0] != ansSignResponse {
			t.Fatalf("proxy B's sign behind proxy A's approval: type = %d", body[0])
		}
		// A collision in A leaves B usable and A's slot held.
		cA2 := dialProxy(t, proxyA)
		cA2.send(signRequest(testKeyBlob, []byte("c"), 0))
		cA2.recvFailure()
		cB.send(signRequest(testKeyBlob, []byte("d"), 0))
		if body := cB.recv(); body[0] != ansSignResponse {
			t.Fatalf("proxy B's second sign: type = %d", body[0])
		}
		if got := agent.count("sign"); got != 2 {
			t.Errorf("upstream sign count = %d, want 2 (both from B)", got)
		}
		cA.close()
		cA2.close()
		cB.close()
	})
}

// TestPipelineCancellation pins the disconnect cancellation with the
// response pipeline FULL — the case a single pending request cannot
// reach: while the writer, the promise queue, the dispatcher and the
// frame backlog all sit wedged behind one pending approval, a client
// that goes away must still have its dialog dismissed and its
// signature left unsigned, no matter which stage its unread requests
// occupy. The reader parked on backpressure cannot see the EOF (it is
// not reading), so the hangup watcher reports the closure instead.
func TestPipelineCancellation(t *testing.T) {
	t.Run("disconnect with the in-flight budget full", func(t *testing.T) {
		agent, agentPath := startFakeAgent(t)
		dir := shortDir(t, "sshpc.")
		helper := writeHelper(t, dir, gateHelper(dir))
		_, proxyPath := startProxy(t, agentPath, confirmCfg(helper, dir, 30*time.Second))

		c := dialProxy(t, proxyPath)
		c.send(signRequest(testKeyBlob, []byte("a"), 0)) // enters approval
		waitFor(t, "the helper to start", func() bool { return fileExists(filepath.Join(dir, "started")) })
		// Fill every promise slot behind the pending approval: the
		// writer waits for the sign's reply and the queue is full. (One
		// frame past the OLD design's 8-slot gate — which parked the
		// reader BEFORE reading it and blinded it to the disconnect.)
		for i := 0; i < 9; i++ {
			c.send([]byte{cmdRequestIdentities})
		}
		c.close() // the client goes away with the budget exhausted
		waitFor(t, "the helper to be killed", func() bool { return !procAlive(helperPID(dir)) })
		// The user clicks Approve on a dialog that lingers on screen:
		// the request is already canceled, nothing may be signed.
		releaseGate(t, dir)
		time.Sleep(200 * time.Millisecond)
		if got := agent.count("sign"); got != 0 {
			t.Fatalf("upstream sign count = %d, want 0 — a disconnected client's approval committed", got)
		}
		if fileExists(filepath.Join(dir, "done")) {
			t.Error("the canceled helper ran to completion instead of being killed")
		}
	})

	t.Run("disconnect while the reader is parked on a full backlog", func(t *testing.T) {
		agent, agentPath := startFakeAgent(t)
		dir := shortDir(t, "sshpc2.")
		helper := writeHelper(t, dir, gateHelper(dir))
		_, proxyPath := startProxy(t, agentPath, confirmCfg(helper, dir, 30*time.Second))

		c := dialProxy(t, proxyPath)
		c.send(signRequest(testKeyBlob, []byte("a"), 0)) // enters approval
		waitFor(t, "the helper to start", func() bool { return fileExists(filepath.Join(dir, "started")) })
		// Pipelined far past both stages: the reader has a frame in hand
		// it cannot deliver and is parked on the backlog — a read can
		// no longer surface the EOF queued behind the client's frames.
		// Only the hangup watcher can still see the disconnect.
		for i := 0; i < 30; i++ {
			c.send([]byte{cmdRequestIdentities})
		}
		c.close()
		waitFor(t, "the helper to be killed", func() bool { return !procAlive(helperPID(dir)) })
		releaseGate(t, dir) // approve the dialog anyway
		time.Sleep(200 * time.Millisecond)
		if got := agent.count("sign"); got != 0 {
			t.Fatalf("upstream sign count = %d, want 0 — a disconnect under backpressure was not seen", got)
		}
		if fileExists(filepath.Join(dir, "done")) {
			t.Error("the canceled helper ran to completion instead of being killed")
		}
	})
}

// TestApproveCommitGate pins the commit gate against the observation
// windows where a marker is already set but the approving phase has
// not been flipped yet — a helper returning success inside such a
// window must NOT commit:
//
//   - gone() closes goneCh (the disconnect marker) BEFORE disconnect()
//     cancels the approving phase;
//   - close() closes p.closed (the shutdown marker) BEFORE its critical
//     section flips the phase and kills the helper.
//
// The markers are re-checked under the signing mutex the commit itself
// takes, so whichever side wins the mutex race, the request stays
// unsigned. The helper is interposed (instant success) so the outcome
// depends only on the gate, and the states are constructed directly —
// in a live session the window is a few instructions wide.
func TestApproveCommitGate(t *testing.T) {
	newProxy := func() *Proxy {
		p := &Proxy{
			cfg:    Config{Confirm: &ConfirmConfig{Helper: "/unused", Timeout: time.Minute}},
			alog:   newAsyncLog(func(string) {}),
			closed: make(chan struct{}),
		}
		t.Cleanup(p.alog.close)
		return p
	}
	orig := runConfirmHelper
	defer func() { runConfirmHelper = orig }()
	runConfirmHelper = func(ctx context.Context, cfg *ConfirmConfig, key []byte) error {
		return nil // success, however late the window made it
	}

	t.Run("helper success after the disconnect marker", func(t *testing.T) {
		p := newProxy()
		c := &client{p: p, goneCh: make(chan struct{})}
		claim := p.admitSign(c)
		defer claim.cancel()
		if !claim.admitted {
			t.Fatal("sign not admitted on a free slot")
		}
		// gone()'s FIRST statement only: the disconnect is observed,
		// the approving phase not yet canceled.
		c.goneOne.Do(func() { close(c.goneCh) })
		if p.approve(claim.ctx, claim.id, testKeyBlob) {
			t.Fatal("approve committed a signature for a client that already left")
		}
		// gone()'s second statement runs late and must still find the
		// approval to cancel; the slot then frees for the next client.
		if halt := p.cancelApprovingFor(c); halt != nil {
			halt()
		}
		p.release(claim.id)
		c2 := &client{p: p, goneCh: make(chan struct{})}
		claim2 := p.admitSign(c2)
		defer claim2.cancel()
		if !claim2.admitted {
			t.Fatal("slot stuck after a discarded disconnect-window success")
		}
		p.release(claim2.id)
	})

	t.Run("helper success after the shutdown marker", func(t *testing.T) {
		p := newProxy()
		c := &client{p: p, goneCh: make(chan struct{})}
		claim := p.admitSign(c)
		defer claim.cancel()
		if !claim.admitted {
			t.Fatal("sign not admitted on a free slot")
		}
		// close()'s FIRST statement only: the proxy is closing, the
		// approving phase not yet flipped, the helper not yet killed.
		close(p.closed)
		if p.approve(claim.ctx, claim.id, testKeyBlob) {
			t.Fatal("approve committed a signature while the proxy is closing")
		}
		p.release(claim.id)
	})
}

func TestConfirmHelperContract(t *testing.T) {
	_, agentPath := startFakeAgent(t)
	dir := shortDir(t, "sshct.")
	helper := writeHelper(t, dir, helperApprove)
	_, proxyPath := startProxy(t, agentPath, func(c *Config) {
		c.Confirm = &ConfirmConfig{
			Helper: helper,
			// The HOST environment only; SSH_ASKPASS_PROMPT is forced to
			// "confirm" on top of whatever this carries.
			Env: []string{
				"SSH_ASKPASS=" + helper,
				"SSH_ASKPASS_PROMPT=not-a-confirm",
				"HOME=/home/tester",
				"SANDBOX_ONLY=leak",
			},
			Dir: dir,
		}
	})

	c := dialProxy(t, proxyPath)
	c.send(signRequest(testKeyBlob, []byte("data"), 0))
	if body := c.recv(); body[0] != ansSignResponse {
		t.Fatalf("reply type = %d", body[0])
	}

	prompt, err := os.ReadFile(filepath.Join(dir, "prompt"))
	if err != nil {
		t.Fatal(err)
	}
	if want := Prompt(testKeyBlob); string(prompt) != want+"\n" {
		t.Errorf("helper prompt = %q, want %q", string(prompt), want)
	}
	env, err := os.ReadFile(filepath.Join(dir, "env"))
	if err != nil {
		t.Fatal(err)
	}
	// The helper sees the configured host environment with
	// SSH_ASKPASS_PROMPT forced to "confirm" (replacing whatever the
	// host carried). The interpreter adds its own PWD/SHLVL/_ entries,
	// so the check is per-variable.
	for _, want := range []string{
		"SSH_ASKPASS_PROMPT=confirm\n",
		"SSH_ASKPASS=" + helper + "\n",
		"HOME=/home/tester\n",
		"SANDBOX_ONLY=leak\n",
	} {
		if !strings.Contains(string(env), want) {
			t.Errorf("helper environment missing %q:\n%s", want, string(env))
		}
	}
	if strings.Contains(string(env), "not-a-confirm") {
		t.Errorf("SSH_ASKPASS_PROMPT was not forced over the host value:\n%s", string(env))
	}
	cwd, err := os.ReadFile(filepath.Join(dir, "cwd"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(string(cwd)) != dir {
		t.Errorf("helper cwd = %q, want the trusted dir %q", string(cwd), dir)
	}
}

func TestFingerprintAndPrompt(t *testing.T) {
	fp := Fingerprint(testKeyBlob)
	if !strings.HasPrefix(fp, "SHA256:") {
		t.Fatalf("fingerprint = %q", fp)
	}
	// sha256 → 32 bytes → 43 unpadded base64 characters.
	if got := len(fp) - len("SHA256:"); got != 43 {
		t.Errorf("fingerprint body length = %d, want 43", got)
	}
	if want := "Allow this sbox session to sign once with key " + fp + "?"; Prompt(testKeyBlob) != want {
		t.Errorf("Prompt = %q", Prompt(testKeyBlob))
	}
}

func TestResolveAskpass(t *testing.T) {
	dir := shortDir(t, "sshra.")
	helper := writeHelper(t, dir, helperApprove)

	// $SSH_ASKPASS wins when it is executable.
	getenv := func(k string) string {
		if k == "SSH_ASKPASS" {
			return helper
		}
		return ""
	}
	got, err := ResolveAskpass(getenv)
	if err != nil || got != helper {
		t.Fatalf("SSH_ASKPASS resolution: %q %v, want the absolute %q", got, err, helper)
	}

	// A RELATIVE $SSH_ASKPASS resolves against the LAUNCHER's working
	// directory at startup — the helper later executes with $WORK as its
	// cwd, and a relative path there would select a different
	// (sandbox-plantable) executable.
	root := shortDir(t, "sshrel.")
	helperDir := filepath.Join(root, "helper")
	launcherDir := filepath.Join(root, "launcher")
	for _, d := range []string{helperDir, launcherDir} {
		if err := os.Mkdir(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	relHelper := writeHelper(t, helperDir, helperApprove)
	t.Chdir(launcherDir) // the launcher's cwd differs from the helper's dir
	got, err = ResolveAskpass(func(k string) string {
		if k == "SSH_ASKPASS" {
			return "../helper/askpass"
		}
		return ""
	})
	if err != nil {
		t.Fatalf("relative SSH_ASKPASS: %v", err)
	}
	if got != relHelper {
		t.Errorf("relative SSH_ASKPASS resolved to %q, want %q (anchored to the launcher cwd)", got, relHelper)
	}

	// A broken $SSH_ASKPASS is a hard error, never a silent fallback.
	_, err = ResolveAskpass(func(k string) string {
		if k == "SSH_ASKPASS" {
			return "/nonexistent/askpass"
		}
		return ""
	})
	if err == nil || !strings.Contains(err.Error(), "SSH_ASKPASS") {
		t.Fatalf("bogus SSH_ASKPASS: err = %v", err)
	}

	// Otherwise an ssh-askpass on $PATH is used.
	binDir := shortDir(t, "sshrb.")
	pathed := filepath.Join(binDir, "ssh-askpass")
	if err := os.WriteFile(pathed, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir)
	got, err = ResolveAskpass(func(string) string { return "" })
	if err != nil || got != pathed {
		t.Fatalf("PATH fallback: %q %v", got, err)
	}

	// A BARE $SSH_ASKPASS name that $PATH resolves to the CURRENT
	// directory (exec.ErrDot — PATH holds "." or an empty entry) is a
	// hard error: the launcher's cwd is untrusted ground (an untrusted
	// checkout's askpass must not approve host signatures). A
	// cwd-local helper is an explicit ./… or absolute choice.
	dot := shortDir(t, "sshdot.")
	for _, name := range []string{"askpass", "ssh-askpass"} {
		if err := os.WriteFile(filepath.Join(dot, name), []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Chdir(dot)
	t.Setenv("PATH", ".")
	_, err = ResolveAskpass(func(k string) string {
		if k == "SSH_ASKPASS" {
			return "askpass"
		}
		return ""
	})
	if err == nil || !strings.Contains(err.Error(), "current directory") {
		t.Fatalf("dot-resolved bare $SSH_ASKPASS: err = %v, want a hard error naming the current directory", err)
	}

	// The automatic ssh-askpass lookup refuses the same hit: it falls
	// through to the installed defaults (or errors) instead of
	// promoting the cwd-local ssh-askpass to the host helper.
	got, err = ResolveAskpass(func(string) string { return "" })
	if err == nil {
		if want := filepath.Join(dot, "ssh-askpass"); got == want {
			t.Fatalf("automatic lookup selected the cwd-local ssh-askpass %q", got)
		}
		if !filepath.IsAbs(got) {
			t.Fatalf("automatic lookup returned the relative %q", got)
		}
	}

	// With nothing resolvable, the error names the flag.
	t.Setenv("PATH", "/nonexistent")
	_, err = ResolveAskpass(func(string) string { return "" })
	if err == nil {
		t.Log("an askpass default exists on this host — the miss case cannot be forced here")
	} else if !strings.Contains(err.Error(), "--ssh-agent-confirm") {
		t.Fatalf("missing helper error = %v", err)
	}
}

// TestAbsPathError pins the anchoring failure: a relative path that
// cannot be anchored (the launcher's cwd was deleted) is an ERROR — a
// silent relative path would later resolve against the HELPER's
// working directory, selecting a different executable.
func TestAbsPathError(t *testing.T) {
	dir := shortDir(t, "sshabs.")
	t.Chdir(dir)
	if err := os.Remove(dir); err != nil {
		t.Fatal(err)
	}
	if _, err := absPath("helper"); err == nil {
		t.Fatal("absPath succeeded with an unanchorable relative path")
	}
}

// TestRelativeHelperExecution pins the whole path end to end: a helper
// configured relative to the LAUNCHER's directory still executes the
// binary that startup resolved, with the trusted directory as its cwd —
// not an executable resolved relative to that cwd.
func TestRelativeHelperExecution(t *testing.T) {
	_, agentPath := startFakeAgent(t)
	root := shortDir(t, "sshrex.")
	helperDir := filepath.Join(root, "helper")
	launcherDir := filepath.Join(root, "launcher")
	workDir := filepath.Join(root, "work")
	for _, d := range []string{helperDir, launcherDir, workDir} {
		if err := os.Mkdir(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	helper := writeHelper(t, helperDir, helperApprove)
	t.Chdir(launcherDir)
	resolved, err := ResolveAskpass(func(k string) string {
		if k == "SSH_ASKPASS" {
			return "../helper/askpass"
		}
		return ""
	})
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}
	if resolved != helper {
		t.Fatalf("resolved = %q, want %q", resolved, helper)
	}
	_, proxyPath := startProxy(t, agentPath, confirmCfg(resolved, workDir, 0))

	c := dialProxy(t, proxyPath)
	defer c.close()
	c.send(signRequest(testKeyBlob, []byte("data"), 0))
	if body := c.recv(); body[0] != ansSignResponse {
		t.Fatalf("reply type = %d, want the signature (the relative helper did not run)", body[0])
	}
	// The helper binary that ran is the one in helperDir (its records
	// are there), with workDir as its cwd — a path-relative-to-Dir exec
	// would have looked for ../helper/askpass under workDir and failed.
	prompt, err := os.ReadFile(filepath.Join(helperDir, "prompt"))
	if err != nil {
		t.Fatalf("the resolved helper never ran: %v", err)
	}
	if want := Prompt(testKeyBlob); string(prompt) != want+"\n" {
		t.Errorf("helper prompt = %q, want %q", string(prompt), want)
	}
	cwd, err := os.ReadFile(filepath.Join(helperDir, "cwd"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(string(cwd)) != workDir {
		t.Errorf("helper cwd = %q, want the trusted dir %q", string(cwd), workDir)
	}
}

func TestWithEnvSetting(t *testing.T) {
	env := []string{"A=1", "SSH_ASKPASS_PROMPT=old", "B=2", "SSH_ASKPASS_PROMPT=dup"}
	got := withEnvSetting(env, "SSH_ASKPASS_PROMPT", "confirm")
	want := "A=1\nSSH_ASKPASS_PROMPT=confirm\nB=2"
	if strings.Join(got, "\n") != want {
		t.Errorf("withEnvSetting = %q, want %q (replaced, deduplicated, order kept)",
			strings.Join(got, "\n"), want)
	}
	got = withEnvSetting([]string{"A=1"}, "X", "y")
	if strings.Join(got, "\n") != "A=1\nX=y" {
		t.Errorf("withEnvSetting append = %q", strings.Join(got, "\n"))
	}
}
