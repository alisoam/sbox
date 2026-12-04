package sshagent

// Optional per-signature approval through the host's askpass helper
// (--ssh-agent-confirm). The helper runs on the HOST, out of band: the
// sandbox never sees the dialog, its environment or its exit status —
// only the resulting allow/deny of one signature.
//
// The helper contract (mirrors OpenSSH's askpass convention):
//
//   - the executable is invoked directly with the fixed prompt text as
//     its sole argument, SSH_ASKPASS_PROMPT=confirm in the environment
//     (forced on top of the configured host environment), a trusted
//     working directory and discarded stdio;
//   - a zero exit status approves ONE signature — and only while the
//     matching request is still awaiting approval, its client still
//     connected and the proxy still live: the commit gate checks all
//     three under the signing mutex, because the disconnect and
//     shutdown markers are set BEFORE the approval is canceled — a
//     helper succeeding inside that window commits nothing. Denial,
//     helper failure, timeout (DefaultConfirmTimeout — an unattended
//     dialog must not hold the sandbox's signing slot forever), client
//     disconnect and sandbox exit all leave the request unsigned;
//   - the helper is cancelled (SIGKILL) and reaped on every exit path:
//     exec.CommandContext kills on context cancellation, cmd.Wait
//     always reaps.
//
// Resolution happens at STARTUP, only when confirmation is enabled,
// from the HOST environment ($SSH_ASKPASS, else an installed
// ssh-askpass): a missing helper is a launch failure, and sandbox
// --env overrides can never influence resolution or execution. The
// resolved path is ABSOLUTE, anchored to the launcher's working
// directory at startup — the helper later runs with $WORK as its own
// working directory, and a relative path would be re-resolved there,
// selecting a different (sandbox-plantable, $WORK/tmp is writable)
// executable. An EXPLICIT relative $SSH_ASKPASS path ("./helper") is
// such an anchor case and is honored. A BARE name is a $PATH lookup
// only, and exec.ErrDot — $PATH resolving it to the CURRENT directory
// — is honored as the error Go intends it to be, in both the
// $SSH_ASKPASS and the automatic ssh-askpass lookup: $PATH entries
// like "." or "" must never let an untrusted checkout's ssh-askpass
// silently become the host approval helper.

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// DefaultConfirmTimeout bounds one askpass approval: an abandoned
// dialog must not wedge the sandbox's single signing slot (every other
// sign fails) forever. ssh-add -c dialogs have no timeout of their own.
// A var so tests can shorten it; Listen applies it whenever
// ConfirmConfig.Timeout is unset.
var DefaultConfirmTimeout = 120 * time.Second

// ConfirmConfig configures the host askpass approval for signatures.
type ConfirmConfig struct {
	// Helper is the resolved host executable — an ABSOLUTE path, as
	// ResolveAskpass returns it. A relative path would be re-resolved
	// against Dir at execution time, selecting a different (possibly
	// sandbox-planted) executable.
	Helper string
	// Env is the helper's environment — the HOST environment. Sandbox
	// --env overrides must never appear here; SSH_ASKPASS_PROMPT=confirm
	// is forced on top of this slice regardless of its contents.
	Env []string
	// Dir is a trusted working directory for the helper (the launch's
	// 0700 $WORK). "" inherits the launcher's cwd.
	Dir string
	// Timeout bounds one approval; 0 or negative ⇒
	// DefaultConfirmTimeout (applied by Listen — an unattended dialog
	// must not hold the sandbox's signing slot forever).
	Timeout time.Duration
}

// runConfirmHelper executes the approval helper. A package variable so
// the late-success regression test can interpose a deterministic result
// (a killed helper's exit status is otherwise not controllable).
var runConfirmHelper = func(ctx context.Context, cfg *ConfirmConfig, keyBlob []byte) error {
	return cfg.runHelper(ctx, keyBlob)
}

// runHelper invokes the resolved executable with the fixed prompt. Only
// the exit status is observed; stdout/stderr are discarded (an askpass
// GUI talking to our terminal would corrupt the run).
func (cfg *ConfirmConfig) runHelper(ctx context.Context, keyBlob []byte) error {
	cmd := exec.CommandContext(ctx, cfg.Helper, Prompt(keyBlob))
	cmd.Env = withEnvSetting(cfg.Env, "SSH_ASKPASS_PROMPT", "confirm")
	if cfg.Dir != "" {
		cmd.Dir = cfg.Dir
	}
	if devnull, err := os.OpenFile(os.DevNull, os.O_RDWR, 0); err == nil {
		cmd.Stdin, cmd.Stdout, cmd.Stderr = devnull, devnull, devnull
		defer devnull.Close()
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	// Always reaped: CommandContext kills on ctx cancellation (collision,
	// disconnect, shutdown, timeout) and Wait blocks until it is gone.
	return cmd.Wait()
}

// Fingerprint renders the ssh-keygen -l spelling of a key blob's
// SHA256 fingerprint (unpadded base64) — the only form in which
// attacker-controlled key material ever reaches a log or a prompt.
func Fingerprint(keyBlob []byte) string {
	sum := sha256.Sum256(keyBlob)
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
}

// Prompt is the fixed approval question. A generic agent signature
// request carries no verified destination hostname (the data blob is
// opaque), so the prompt names the grant and the key, not a host.
func Prompt(keyBlob []byte) string {
	return "Allow this sbox session to sign once with key " + Fingerprint(keyBlob) + "?"
}

// askpassDefaults mirrors the compiled-in askpass default OpenSSH
// installs under across distributions, for hosts without one on $PATH.
var askpassDefaults = []string{
	"/usr/bin/ssh-askpass",
	"/usr/lib/ssh/ssh-askpass",
	"/usr/lib64/ssh/ssh-askpass",
	"/usr/libexec/ssh/ssh-askpass",
	"/usr/libexec/openssh/ssh-askpass",
	"/usr/lib/openssh/gnome-ssh-askpass",
	"/usr/lib/ssh/gnome-ssh-askpass",
}

// ResolveAskpass resolves the confirmation helper from the HOST
// environment ($SSH_ASKPASS — an executable path or a $PATH name) or
// an installed ssh-askpass, at startup and only when confirmation is
// enabled. The result is ALWAYS an absolute host path: the helper is
// later executed with $WORK as its working directory, so a relative
// path would silently select a different (possibly sandbox-planted)
// executable there — resolution happens once, against the launcher's
// working directory, before any directory change. Missing ⇒ an error:
// the launch fails before the sandbox starts rather than silently
// skipping approvals. getenv is injectable for tests; nil uses
// os.Getenv.
func ResolveAskpass(getenv func(string) string) (string, error) {
	if getenv == nil {
		getenv = os.Getenv
	}
	if v := strings.TrimSpace(getenv("SSH_ASKPASS")); v != "" {
		if strings.Contains(v, "/") {
			// An explicit path, possibly relative: the user named THIS
			// file, so anchor it to the launcher's cwd here (runHelper
			// later executes it from a different directory). exec.ErrDot
			// never accompanies an explicit path on Go's side, but
			// accepting it costs nothing and is version-robust.
			p, err := exec.LookPath(v)
			if err != nil && !errors.Is(err, exec.ErrDot) {
				return "", fmt.Errorf("--ssh-agent-confirm: $SSH_ASKPASS %q is not an executable", v)
			}
			return absPath(p)
		}
		// A bare name: a $PATH lookup. exec.ErrDot means $PATH resolved
		// it to the CURRENT directory — honor Go's speed bump instead of
		// quietly promoting the launcher's cwd into the helper search
		// path (an untrusted checkout's askpass must not approve host
		// signatures). A cwd-local helper must be an EXPLICIT choice.
		p, err := exec.LookPath(v)
		if err != nil {
			if errors.Is(err, exec.ErrDot) {
				return "", fmt.Errorf("--ssh-agent-confirm: $SSH_ASKPASS %q resolves to the "+
					"current directory; name it as ./… or with an absolute path", v)
			}
			return "", fmt.Errorf("--ssh-agent-confirm: $SSH_ASKPASS %q is not an executable", v)
		}
		return absPath(p)
	}
	// No $SSH_ASKPASS: an installed ssh-askpass. ErrDot here (a $PATH
	// containing "." or an empty entry) would select a cwd-local
	// ssh-askpass — treat it like a lookup miss and fall through to the
	// compiled-in defaults. err == nil implies an absolute path.
	if p, err := exec.LookPath("ssh-askpass"); err == nil {
		return absPath(p)
	}
	for _, p := range askpassDefaults {
		if st, err := os.Stat(p); err == nil && st.Mode()&0o111 != 0 {
			return p, nil // absolute paths by construction
		}
	}
	return "", errors.New("--ssh-agent-confirm: no askpass helper found — set $SSH_ASKPASS " +
		"to one or install ssh-askpass")
}

// absPath anchors p to the current working directory (the launcher's,
// at startup). A resolution failure is an ERROR, never a silent
// relative path: unanchored, the helper would later resolve against
// ITS working directory ($WORK) instead — a different, possibly
// sandbox-plantable executable.
func absPath(p string) (string, error) {
	if filepath.IsAbs(p) {
		return p, nil
	}
	abs, err := filepath.Abs(p)
	if err != nil {
		return "", fmt.Errorf("--ssh-agent-confirm: cannot anchor %q to the working directory: %w", p, err)
	}
	return abs, nil
}

// withEnvSetting returns env with name set to value: an existing entry
// is replaced in place, duplicates dropped, a missing name appended.
func withEnvSetting(env []string, name, value string) []string {
	out := make([]string, 0, len(env)+1)
	set := false
	for _, kv := range env {
		if strings.HasPrefix(kv, name+"=") {
			if !set {
				out = append(out, name+"="+value)
				set = true
			}
			continue
		}
		out = append(out, kv)
	}
	if !set {
		out = append(out, name+"="+value)
	}
	return out
}
