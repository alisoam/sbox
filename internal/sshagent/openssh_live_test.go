package sshagent

// Live compatibility tests against real OpenSSH binaries (all skip
// when the needed tools are missing): a disposable ssh-agent, a
// throwaway key, ssh-add list/sign/delete through the proxy, and a
// destination-constrained key authenticating to a local sshd.

import (
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func lookAll(t *testing.T, names ...string) []string {
	t.Helper()
	var paths []string
	for _, n := range names {
		p, err := exec.LookPath(n)
		if err != nil {
			t.Skipf("live ssh-agent compat: %s is not installed", n)
		}
		paths = append(paths, p)
	}
	return paths
}

// startSSHAgent launches a disposable `ssh-agent -a PATH` and returns
// the socket path.
func startSSHAgent(t *testing.T, sshAgent string) string {
	t.Helper()
	dir := shortDir(t, "sshla.")
	sock := filepath.Join(dir, "agent.sock")
	out, err := exec.Command(sshAgent, "-a", sock).Output()
	if err != nil {
		t.Skipf("live ssh-agent compat: cannot start a disposable agent: %v (%s)", err, out)
	}
	// "SSH_AUTH_SOCK=path; export SSH_AUTH_SOCK; SSH_AGENT_PID=pid; ..."
	for _, kv := range strings.Split(string(out), ";") {
		if v, ok := strings.CutPrefix(strings.TrimSpace(kv), "SSH_AGENT_PID="); ok {
			pid, perr := strconv.Atoi(v)
			if perr == nil {
				t.Cleanup(func() {
					proc, err := os.FindProcess(pid)
					if err == nil {
						_ = proc.Kill()
					}
				})
			}
		}
	}
	return sock
}

// runSSH runs a command with SSH_AUTH_SOCK pointed at sock.
func runSSH(t *testing.T, sock string, name string, args ...string) (string, error) {
	t.Helper()
	cmd := exec.Command(name, args...)
	cmd.Env = append(os.Environ(), "SSH_AUTH_SOCK="+sock)
	var out strings.Builder
	cmd.Stdout, cmd.Stderr = &out, &out
	err := cmd.Run()
	return out.String(), err
}

func TestOpenSSHAgentCompat(t *testing.T) {
	sshAdd, sshKeygen, sshAgent := lookAll(t, "ssh-add", "ssh-keygen", "ssh-agent")[0],
		lookAll(t, "ssh-add", "ssh-keygen", "ssh-agent")[1],
		lookAll(t, "ssh-add", "ssh-keygen", "ssh-agent")[2]
	_ = sshAdd
	_ = sshKeygen

	dir := shortDir(t, "sshoc.")
	key := filepath.Join(dir, "id_ed25519")
	if out, err := runSSH(t, "", sshKeygen, "-q", "-t", "ed25519", "-N", "", "-C", "sbox-test", "-f", key); err != nil {
		t.Fatalf("ssh-keygen: %v\n%s", err, out)
	}

	agentSock := startSSHAgent(t, sshAgent)
	// Load the key DIRECTLY into the disposable agent (not through the
	// proxy: adding keys is exactly what the filter refuses).
	if out, err := runSSH(t, agentSock, sshAdd, key); err != nil {
		t.Fatalf("ssh-add (direct): %v\n%s", err, out)
	}

	srv, proxyPath := startProxy(t, agentSock)
	defer srv.Close()

	// Listing through the proxy works.
	out, err := runSSH(t, proxyPath, sshAdd, "-l")
	if err != nil {
		t.Fatalf("ssh-add -l through the proxy: %v\n%s", err, out)
	}
	if !strings.Contains(out, "SHA256:") || !strings.Contains(out, "sbox-test") {
		t.Errorf("ssh-add -l output = %q", out)
	}

	// Signing through the proxy works (ssh-add -T: sign + verify).
	if out, err := runSSH(t, proxyPath, sshAdd, "-T", key+".pub"); err != nil {
		t.Errorf("ssh-add -T through the proxy: %v\n%s", err, out)
	}

	// Removing all identities through the proxy FAILS and the key
	// stays loaded.
	if out, err := runSSH(t, proxyPath, sshAdd, "-D"); err == nil {
		t.Errorf("ssh-add -D through the proxy succeeded — the filter must refuse it:\n%s", out)
	} else if !strings.Contains(out, "Failed to remove all identities") {
		t.Logf("ssh-add -D output: %s", out)
	}
	out, err = runSSH(t, agentSock, sshAdd, "-l")
	if err != nil {
		t.Fatalf("ssh-add -l (direct) after the -D attempt: %v\n%s", err, out)
	}
	if !strings.Contains(out, "sbox-test") {
		t.Errorf("the key was removed from the host agent through the proxy:\n%s", out)
	}
}

func TestOpenSSHAgentConfirm(t *testing.T) {
	bins := lookAll(t, "ssh-add", "ssh-keygen", "ssh-agent")
	sshAdd, sshKeygen, sshAgent := bins[0], bins[1], bins[2]

	dir := shortDir(t, "sshck.")
	key := filepath.Join(dir, "id_ed25519")
	if out, err := runSSH(t, "", sshKeygen, "-q", "-t", "ed25519", "-N", "", "-f", key); err != nil {
		t.Fatalf("ssh-keygen: %v\n%s", err, out)
	}
	agentSock := startSSHAgent(t, sshAgent)
	if out, err := runSSH(t, agentSock, sshAdd, key); err != nil {
		t.Fatalf("ssh-add (direct): %v\n%s", err, out)
	}

	// An askpass stand-in that approves (exit 0), recording its prompt.
	helper := writeHelper(t, dir, helperApprove)
	srv, proxyPath := startProxy(t, agentSock, func(c *Config) {
		c.Confirm = &ConfirmConfig{Helper: helper, Env: os.Environ(), Dir: dir}
	})
	defer srv.Close()

	if out, err := runSSH(t, proxyPath, sshAdd, "-T", key+".pub"); err != nil {
		t.Errorf("approved ssh-add -T: %v\n%s", err, out)
	}
	prompt, err := os.ReadFile(filepath.Join(dir, "prompt"))
	if err != nil || !strings.Contains(string(prompt), "SHA256:") {
		t.Errorf("askpass prompt = %q (%v) — expected the key fingerprint", string(prompt), err)
	}

	// Denial: the helper exits 1, nothing reaches the agent.
	writeHelper(t, dir, helperDeny)
	if out, err := runSSH(t, proxyPath, sshAdd, "-T", key+".pub"); err == nil {
		t.Errorf("denied ssh-add -T succeeded:\n%s", out)
	}
}

// TestOpenSSHDestinationConstraints authenticates to a local sshd with
// a destination-constrained key through the proxy: the allowed
// destination (the sshd whose host key the constraint names) works, and
// a second server with a different host key is refused by the AGENT —
// the constraint check rides the session-bind frame the proxy forwards.
// Skips when sshd/ssh/ssh-add/ssh-keygen/ssh-agent are unavailable or
// the local sshd cannot run (no /run/sshd privilege separation dir,
// setuid-only sshd, ...).
func TestOpenSSHDestinationConstraints(t *testing.T) {
	bins := lookAll(t, "ssh", "ssh-add", "ssh-keygen", "ssh-agent")
	ssh, sshAdd, sshKeygen, sshAgent := bins[0], bins[1], bins[2], bins[3]
	sshd, err := exec.LookPath("sshd")
	if err != nil {
		sshd = "/usr/sbin/sshd"
		if _, serr := os.Stat(sshd); serr != nil {
			t.Skip("live destination constraints: sshd is not installed")
		}
	}

	dir := shortDir(t, "sshdc.")
	user := os.Getenv("USER")
	if user == "" {
		user = "tester"
	}

	// The identity the agent will hold (constrained), authorized on
	// BOTH servers: only the destination constraint can tell them apart.
	userKey := filepath.Join(dir, "id_user")
	if out, err := runSSH(t, "", sshKeygen, "-q", "-t", "ed25519", "-N", "", "-f", userKey); err != nil {
		t.Fatalf("user key: %v\n%s", err, out)
	}
	pub, err := os.ReadFile(userKey + ".pub")
	if err != nil {
		t.Fatal(err)
	}
	// The client will carry the .pub as its IdentityFile; 0600 keeps ssh
	// from warning about it (it would otherwise refuse to even look).
	if err := os.Chmod(userKey+".pub", 0o600); err != nil {
		t.Fatal(err)
	}

	// startServer runs one sshd with its own host key on a free port.
	startServer := func(name string) (hostkeyPub, port string) {
		t.Helper()
		hk := filepath.Join(dir, name+"_hk")
		if out, err := runSSH(t, "", sshKeygen, "-q", "-t", "ed25519", "-N", "", "-f", hk); err != nil {
			t.Fatalf("hostkey %s: %v\n%s", name, err, out)
		}
		// A free port (small race between close and sshd bind).
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("port probe: %v", err)
		}
		port = strconv.Itoa(l.Addr().(*net.TCPAddr).Port)
		l.Close()

		ak := filepath.Join(dir, name+"_ak")
		if err := os.WriteFile(ak, pub, 0o600); err != nil {
			t.Fatal(err)
		}
		cfg := filepath.Join(dir, name+"_sshd.conf")
		conf := fmt.Sprintf("Port %s\nListenAddress 127.0.0.1\nHostKey %s\n"+
			"PubkeyAuthentication yes\nPasswordAuthentication no\nKbdInteractiveAuthentication no\n"+
			"PermitRootLogin no\nStrictModes no\nUsePAM no\nAuthorizedKeysFile %s\n"+
			"LogLevel ERROR\n", port, hk, ak)
		if err := os.WriteFile(cfg, []byte(conf), 0o600); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command(sshd, "-D", "-f", cfg)
		cmd.Stdout, cmd.Stderr = io.Discard, io.Discard
		if err := cmd.Start(); err != nil {
			t.Skipf("live destination constraints: sshd will not start: %v", err)
		}
		t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
		// Wait until the server accepts connections.
		deadline := time.Now().Add(5 * time.Second)
		for {
			c, derr := net.DialTimeout("tcp", "127.0.0.1:"+port, 100*time.Millisecond)
			if derr == nil {
				c.Close()
				break
			}
			if time.Now().After(deadline) {
				_ = cmd.Process.Kill()
				_ = cmd.Wait()
				t.Skipf("live destination constraints: sshd never came up on port %s", port)
			}
			time.Sleep(20 * time.Millisecond)
		}
		hkPub, err := os.ReadFile(hk + ".pub")
		if err != nil {
			t.Fatal(err)
		}
		return string(hkPub), port
	}

	allowedPub, allowedPort := startServer("allowed")
	otherPub, otherPort := startServer("other")

	// The constraint names 127.0.0.1 with the ALLOWED server's host key
	// ONLY — ssh-add -h loads every matching known_hosts entry, so the
	// other server's key must not appear here.
	knownHosts := filepath.Join(dir, "known_hosts")
	if err := os.WriteFile(knownHosts, []byte("127.0.0.1 "+allowedPub), 0o600); err != nil {
		t.Fatal(err)
	}
	_ = otherPub

	agentSock := startSSHAgent(t, sshAgent)
	// Load the key DIRECTLY (the proxy refuses key management), then
	// REMOVE the private key file: the ssh client must go through the
	// agent (and its constraint) or not at all.
	if out, err := runSSH(t, agentSock, sshAdd, "-H", knownHosts, "-h", user+"@127.0.0.1", userKey); err != nil {
		t.Fatalf("ssh-add -h (direct): %v\n%s", err, out)
	}
	if err := os.Remove(userKey); err != nil {
		t.Fatal(err)
	}

	srv, proxyPath := startProxy(t, agentSock)
	defer srv.Close()

	// sshAuth authenticates to 127.0.0.1:port through the proxied agent:
	// IdentitiesOnly plus the PUBLIC key means only the agent can sign
	// (the private key file is gone), so any other identity on the host
	// is out of the picture.
	sshAuth := func(port string) error {
		cmd := exec.Command(ssh,
			"-p", port,
			"-o", "BatchMode=yes",
			"-o", "IdentitiesOnly=yes",
			"-i", userKey+".pub",
			"-o", "StrictHostKeyChecking=no",
			"-o", "UserKnownHostsFile=/dev/null",
			"-o", "ConnectTimeout=10",
			"-o", "PubkeyAuthentication=yes",
			"-o", "PasswordAuthentication=no",
			user+"@127.0.0.1", "true")
		cmd.Env = append(os.Environ(), "SSH_AUTH_SOCK="+proxyPath)
		var out strings.Builder
		cmd.Stdout, cmd.Stderr = &out, &out
		err := cmd.Run()
		if err != nil {
			t.Logf("ssh to port %s:\n%s", port, out.String())
		}
		return err
	}

	// The constrained destination: the constraint's host key matches the
	// session binding forwarded through the proxy, so the agent signs.
	if err := sshAuth(allowedPort); err != nil {
		t.Errorf("authentication to the constrained destination failed: %v", err)
	}
	// The other server: different host key, the agent refuses to sign.
	if err := sshAuth(otherPort); err == nil {
		t.Error("authentication to a destination outside the constraint succeeded")
	}
}
