# sbox

Run a command in a [bubblewrap](https://github.com/containers/bubblewrap) sandbox
with an **allowlisted network** — untrusted code can compute, but it can only
talk to the hosts you name, and everything else fails closed.

```console
$ sbox -a pypi.org -a files.pythonhosted.org -- pip install requests
$ sbox -a github.com -- git clone https://github.com/torvalds/linux
$ sbox -a example.com -v -- curl -sI https://example.com
$ sbox --ssh-agent -a github.com -- git clone git@github.com:me/repo.git
$ sbox --overlay "$PWD" --overlay-size 1GiB -- make
```

Why not just `bwrap` alone? Namespaces hide the network but give you no
policy: it is all or nothing. `sbox` adds the missing piece — a
default-deny egress allowlist — with a standalone Go binary using only the
standard library.

## Requirements

- Linux with unprivileged user namespaces (many containers block this —
  bwrap then fails with "No permissions to create a new namespace")
- `bwrap` and `socat` on the host (`--net` needs only `bwrap`)
- Go >= 1.26 to build; the installed binary needs no language runtime
- seccomp deny-list: any `bwrap >= 0.4.1` (`--seccomp`) or newer
  (`--add-seccomp-fd`); `>= 0.8` additionally disables nested user
  namespaces at the kernel level (`--disable-userns` — probed once per
  launch with the same namespace/pid flags as the real argv; hosts where
  that combination cannot work, e.g. setuid bwrap, keep running on the
  seccomp deny rules alone, with a note shown at most once a day) and
  `>= 0.10` mounts binds from pinned fds (no check-to-mount race). Older
  bwrap degrades with a loud note; without seccomp support the launcher
  refuses to run unless `--no-seccomp` is passed explicitly.
- `--overlay` additionally needs `bwrap >= 0.11` in non-setuid mode (the
  overlay options are refused by setuid bwrap), the pinned-fd binds of
  `>= 0.10`, and a kernel with unprivileged overlayfs (Linux >= 5.11);
  hosts that fail a live probe of the selected arrangement refuse the launch.
  The default staged mode also needs nested namespaces. Explicit
  `--overlay-mode single` avoids nesting with the trade-offs described below.

## Install

Build and install from the repository root:

```sh
CGO_ENABLED=0 go build -o sbox ./cmd/sbox
install -Dm755 sbox ~/.local/bin/sbox
```

The default static build uses Go's DNS
resolver; custom NSS backends such as mDNS and myhostname are not supported.

## Usage

```
sbox [options] [--] COMMAND [args...]
sbox [options] --shell
```

Everything after the first positional (or `--`) is the sandboxed command.

| Option | Meaning |
| --- | --- |
| `-a, --allow HOST` | Allow `HOST` and its subdomains (suffix match on a dot boundary). Also accepts IPs, CIDRs and an optional `:port` (`example.com:443`, `203.0.113.0/24`, `[2001:db8::]/32`). A trailing `!private` (`mirror.corp!private`) lets that one **name** resolve into private ranges — internal mirrors on the `$no_proxy` direct route. Repeatable. |
| `-A, --allow-file FILE` | File with allow entries, one per line, `#` comments. Repeatable. |
| `-L, --local-forward SPEC` | Listen on the host and forward TCP to a sandbox service. Repeatable. |
| `-R, --remote-forward SPEC` | Listen in the sandbox and forward TCP to a host-side destination. Repeatable. |
| `-b, --bind PATH` | Bind `PATH` read-write into the sandbox. Protected roots include `$HOME`, `~/.ssh`, `~/.config` and `~/.local`. With `--home`, `-b "$HOME"` is allowed. Repeatable. |
| `-r, --ro-bind PATH` | Bind `PATH` read-only. Protected roots include `$HOME`, `~/.ssh`, `~/.config` and `~/.local`. Repeatable. |
| `--bind-socket PATH` | Explicit opt-in to bind a socket, a runtime-dir path, or a socket-bearing directory that `-b`/`-r` refuse by default. **Read-only** for socket files and `/run`/`$XDG_RUNTIME_DIR` paths (connect-only — *never* read-write: `-b PATH --bind-socket PATH` is refused too); **read-write** for a plain directory (socket-bearing project dirs — `puma.sock`, `.s.PGSQL.5432`, `.git/fsmonitor--daemon.ipc`; combine with `-r PATH` for read-only; rw does let the sandbox replace the sockets inside it — the intended trade-off, since such dirs need writes). Repeatable; known control sockets, protected paths and anything inside `/proc`, `/sys` or `/dev` stay refused. |
| `--overlay PATH` | Mount an existing directory at its resolved path as a **disposable writable view**: reads see the real tree; creates, edits, deletes, renames, chmods and links stay in private storage that vanishes on exit. Repeatable. Sources use bind validation (protected paths, control sockets, socket-bearing trees and runtime dirs are refused, with **no opt-in**), cannot overlap `--home` or explicit binds, and cannot duplicate or nest. An overlay covering cwd replaces its automatic mount; cwd outside all overlays mounts **read-only** (`-b "$PWD"` opts back in). Requires non-setuid bwrap with overlay and fd-bind support, plus unprivileged overlayfs. The selected mode is probed before launch. |
| `--overlay-mode MODE` | `staged` (default): two bwrap levels, sources pinned through mount time, shared storage cap. `single`: one bwrap using `--tmp-overlay`; sources are validated but **reopened by pathname**, so concurrent host swaps can redirect a mount. Single mode warns on each run and has only the kernel default tmpfs limit; it rejects `--overlay-size`. Applies to all overlays. Neither mode falls back to the other. |
| `--overlay-size SIZE` | **Staged mode only.** Combined storage cap for every overlay's writable layer: `1GiB` (the default), `500MB`, `1073741824` — bounds 1MiB..16TiB. Writes past the cap fail with `ENOSPC`; they never fall back to the host tree. The cap bounds the overlay store only, not total process memory, CPU or PIDs. |
| `--env NAME[=VALUE]` | Forward one host variable (`--env API_TOKEN`) or set a literal value (`--env EDITOR=nvim`). `NAME=` sets an empty string; forwarding an unset host name is an error. Repeatable; the last value wins over sandbox defaults. Names must match `[A-Za-z_][A-Za-z0-9_]*`. Values are handed over by file descriptor and applied inside the sandbox — they never appear in the sandbox processes' command lines (`/proc/<pid>/cmdline` is world-readable). |
| `--ro-cwd` | Mount the current directory read-only (default: read-write). |
| `--home` | Bind the real `$HOME` (default: private tmpfs home). |
| `--gui` | Pass through Wayland (preferred) and X11 sockets. |
| `--ssh-agent` | Forward the host SSH agent through a **filtering proxy** mounted read-only at `/run/ssh-agent.sock` (`$SSH_AUTH_SOCK` preset). Identity listing, signing and the OpenSSH session binding pass through to the host agent; every other operation — adding or removing keys (`ssh-add`/`-D`), locking (`-x`), smartcards — is refused **locally**, so the sandbox cannot mutate the shared agent. One signature at a time per sandbox (no queue): a second request while one is pending — including a hardware-token touch — or being approved fails immediately, and a pending approval dialog is canceled. The host agent's own key policy (a touch-required token, `ssh-add -c` confirmations, destination constraints) still applies on top. |
| `--ssh-agent-confirm` | Implies `--ssh-agent`: additionally require one approval from the host's askpass helper (`$SSH_ASKPASS`, else an installed `ssh-askpass`) before each signature is forwarded — the prompt names the key's SHA256 fingerprint. The helper is resolved at startup to an absolute host path; a bare name is looked up on `$PATH` only — `$PATH` entries naming the current directory are refused (`exec.ErrDot`), so a checkout's local `ssh-askpass` never becomes the approval dialog. A missing helper fails the launch. Denial, timeout, sandbox exit, a canceled dialog or a client disconnect leaves the request unsigned; a token touch or the host agent's own confirmation may still follow. |
| `--filter-output` | Sanitize stdout/stderr host-side through a PTY filter: strip dangerous ANSI escape sequences (OSC 52 clipboard writes, terminal queries, invisible text, cursor manipulation), keep text and safe SGR colors. Without it raw sandbox bytes reach your terminal — use it for untrusted work. |
| `--strict-crlf` | With `--filter-output` (implied): additionally drop `\r` not followed by `\n`, defeating single-line overwrite spoofs. Breaks progress bars. |
| `--upstream URL` | Chain egress through an upstream proxy: `http://`, `https://`, `socks5://`, `socks5h://` (userinfo supported). Default: `$SBOX_UPSTREAM`, else `$https_proxy`/`$HTTPS_PROXY`; empty string forces direct. `$NO_PROXY`/`$no_proxy` is honored when chaining (lowercase wins; it picks the route only — the allowlist still applies; network entries match literal IPs, internal *names* need `-a name!private` to survive the SSRF guard on the direct route). |
| `--upstream-insecure` | Skip TLS verification of an `https://` upstream (or `$SBOX_UPSTREAM_INSECURE`). |
| `--net` | Share the host network namespace: direct egress, no proxy/allowlist (`-a/-A/--upstream` ignored). |
| `--no-seccomp` | Do not install the seccomp deny-list. Without it the launcher FAILS CLOSED: if the filter cannot be installed (bwrap < 0.4.1, unsupported architecture) it refuses to run rather than run unfiltered. |
| `-v, --verbose` | Log every allow/deny decision to stderr. |
| `--shell` | Run an interactive shell (`$SHELL` if usable, else bash). |

### TCP port forwarding

Publish a sandbox HTTP server on host loopback port 8080:

```sh
sbox -L 8080:8000 -- python3 -m http.server 8000 --bind 127.0.0.1
# From the host
curl http://127.0.0.1:8080
```

Reach a host service on port 3000 from sandbox loopback port 8080:

```sh
sbox -R 8080:3000 -- curl http://127.0.0.1:8080
```

Both flags take `[BIND_IP:]LISTEN_PORT:DEST_IP:DEST_PORT`, or `LISTEN_PORT:DEST_PORT`
for loopback on both ends. IPs are literals, with brackets for IPv6. Omitted addresses and
`localhost` mean `127.0.0.1`. For example, `-L '[::1]:8080:[::1]:8000'` uses IPv6 loopback.
Binding to `0.0.0.0` on the host exposes the port on all host IPv4 interfaces.
Forwards can be repeated or combined. The destination service can start after the listener.
Rule sets are checked for loops before anything listens: a forward whose destination any
rule's listener can capture — its own or another's, in the namespace that owns the listener,
wildcard binds (`0.0.0.0`, `[::]`) counting for their whole port — is refused at startup.
Each hop of such a loop would open another connection until the launcher runs out of
file descriptors.

Each rule grants direct access to its fixed TCP destination. A remote forward connects from
the host independently of `--allow`, `no_proxy`, and `--upstream`. Other sandbox traffic
continues to use the existing network policy. The launcher owns the host listeners and
connections: every listener is reserved before the sandbox launches and only begins serving
once the sandbox itself reports readiness through a private FIFO — after bubblewrap has
finished its mount and namespace setup and every in-sandbox listener is up — so a failed
launch never forwards a byte. Concurrent streams are capped PER FORWARD by counting accepted
connections (idle listeners cost nothing; a forward at its limit holds at most one accepted
client while it waits for a slot) — per-rule budgets keep a multi-hop chain from deadlocking:
with one shared pool the first hops could hold every slot while waiting for downstream hops
that then never get admitted. Transient accept failures — descriptor shortages, routing
errors — pause accepting with backoff and resume once the condition clears instead of killing
the forward for the rest of the run. The bridge's readiness write is mandatory — a sandbox that
cannot signal never runs its payload. A run whose sandbox exits before reporting readiness
fails, even when the payload itself exited zero; a byte that merely raced the exit still
counts, and forwards never start on a sandbox that already exited — relays close the moment
an exit is observed, before the final output drain. In isolated mode, a
filtered
`socat` inside the sandbox relays each stream over a private filesystem Unix socket and
allows up to an hour for a response after a TCP half-close. Its startup readiness check
runs in a subshell, so it can never overwrite `--env` values with fields read from the
kernel socket tables.
With `--net`, both endpoints are in the host network namespace.

### Environment variables

The sandbox starts with a cleared environment plus `HOME`, `USER`, `TERM`, `PATH`,
`LANG`, the generated proxy settings, and variables enabled by `--gui` or `--ssh-agent`.
Use `--env` before the command separator to add or override values:

```sh
./sbox --overlay "$PWD" --overlay-mode single \
  --env API_TOKEN --env EDITOR=nvim --env 'MY_MESSAGE=hello world' \
  -- /bin/zsh -i
```

`API_TOKEN` must be set in the host environment. Explicit values are passed verbatim;
sbox does not evaluate shell expressions in them. Quote values in your host shell as
needed. Repeating a name selects the last value, including an empty value (`--env NAME=`).
These options change only the sandbox environment: `--env HOME=/tmp/custom` does not
change the home mount, and `--env https_proxy=...` does not configure the host-side
upstream proxy (use `--upstream` for that). Values travel to the sandbox by file
descriptor (bwrap `--ro-bind-data` plus a filtered in-sandbox helper that applies them
before exec'ing the bridge), so a forwarded secret never lands in any sandbox
process's world-readable `/proc/<pid>/cmdline`.

### Development shell

For an existing zsh/Neovim/OpenCode setup, [`examples/configured-shell.sh`](examples/configured-shell.sh)
mounts the configuration read-only and overlays the cache, language/plugin data, application
state, and current project. It adds read-only Homebrew and `~/.local/bin` mounts, forwards
the SSH agent, and allows `github.com` and `git.divar.cloud`:

```sh
./examples/configured-shell.sh
# Or run a tool directly, without shell aliases:
./examples/configured-shell.sh nvim
./examples/configured-shell.sh tmux new-session
```

The listed config/state paths must already exist. Changes to overlaid state disappear on exit.
The script loads your existing shell configuration; aliases that themselves launch bwrap
still attempt another sandbox. Use the actual command (for example `command nvim`) inside
the shell, or invoke the tool directly through the script as shown above.

[`examples/dev-shell.sh`](examples/dev-shell.sh) opens zsh with tmux and Neovim
available, forwards the SSH agent, and allows `github.com` and `git.divar.cloud`.
It binds the current directory read-write, so project edits persist on the host,
while the home and `/tmp` remain private. Set `SBOX_WORKSPACE_MODE=readonly` to
prevent project writes or `SBOX_WORKSPACE_MODE=overlay` for disposable edits.
Use `SBOX_WORKSPACE_MODE=overlay-single` for disposable edits with one bwrap,
accepting pathname races and no configurable storage cap.

```sh
CGO_ENABLED=0 go build -o sbox ./cmd/sbox
SBOX_BIN=./sbox ./examples/dev-shell.sh
# Or run a specific command in the same environment:
SBOX_BIN=./sbox ./examples/dev-shell.sh tmux new-session
# Optional workspace modes:
SBOX_WORKSPACE_MODE=readonly SBOX_BIN=./sbox ./examples/dev-shell.sh
SBOX_WORKSPACE_MODE=overlay SBOX_BIN=./sbox ./examples/dev-shell.sh
SBOX_WORKSPACE_MODE=overlay-single SBOX_BIN=./sbox ./examples/dev-shell.sh
```

The launcher mounts the whole Homebrew prefix (`$HOMEBREW_PREFIX`, default
`/home/linuxbrew/.linuxbrew`), `~/.local/bin`, and `~/.ssh/authorized_keys`
read-only. It also mounts `~/.ssh/known_hosts` read-only when present for SSH
server verification. `/usr` (including `/usr/bin`) and `/bin` are already
read-only system mounts. Homebrew's `bin` and `sbin`, `~/.local/bin`, and the
system binary directories form the sandbox PATH. Install zsh, tmux, Neovim,
Git, and OpenSSH in those locations first, and load your keys into an SSH agent.
The script checks these prerequisites before launching.

The private `.ssh` directory gets mode `0700`; the script does not change host
ownership or run as root. Full-screen tmux and Neovim need terminal cursor
controls, so this example leaves output filtering off. It retains sbox's
seccomp filter and network restrictions. The current directory must pass bind
validation. Overlay mode additionally requires non-overlapping mounts and a
successful overlay probe; Ubuntu's AppArmor policy can block staged mode's nested
bwrap setup even when single mode works. The script never changes host policy
or silently falls back to a different workspace mode.

## How it works

- **Interactive terminals:** when stdin, stdout, and stderr are terminals, sbox automatically
  forwards them through a private PTY. A read-only copy of its terminal helper runs after
  bwrap installs seccomp, attaches the PTY as the sandbox's controlling terminal, and execs
  the bridge as PID 1; in terminal sessions (interactive, and `--filter-output` with a tty on
  stdin) the bridge runs the command as its foreground child, so Ctrl-C reaches direct
  commands too (PID 1 itself would drop default-disposition signals like SIGINT).
  The host terminal descriptor stays outside the sandbox.
  Shell job control, Ctrl-C, resizing, tmux, and full-screen editors work without a `script`
  wrapper. Terminal settings are restored on exit. Output control sequences are preserved
  unless `--filter-output` is enabled; that filter is intentionally unsuitable for full-screen
  tools. Pipes and redirected streams retain direct I/O unless filtering is requested.
- **No network stack in the sandbox.** `bwrap --unshare-all` removes it; the
  default egress is the proxy Unix socket at `/run/proxy.sock`. Explicit TCP forwards use
  separate private sockets.
- **The launcher hosts the proxy.** A goroutine serves SOCKS5 and HTTP CONNECT
  on the Unix socket. Upstream credentials stay in memory; no proxy config
  containing credentials is written to disk. Killing the launcher also stops
  its proxy.
- **Inside**, a `socat` loopback bridge makes the proxy available at
  `127.0.0.1:1080`, auto-detecting SOCKS5 vs HTTP per connection — so
  `http_proxy=http://127.0.0.1:1080` works for tools that do not understand
  `socks5h://` (npm, apt, ...). Proxy env vars are preset; apps that ignore
  them can still connect to explicitly forwarded sandbox ports.
- **ssh** ignores proxy env vars, so proxied mode injects `/etc/ssh/ssh_config`
  with a `ProxyCommand` through the bridge: `ssh`/`scp`/`sftp` and
  git-over-ssh ride the same allowlist-checked proxy. `~/.ssh/config` still
  wins per-option. No `known_hosts` is injected: pass `-r ~/.ssh/known_hosts`
  or verify host keys interactively. Noninteractive launches fail closed if
  no trusted key is available.
- **Startup self-test:** before the sandbox starts, a non-allowed destination
  is probed on the real socket and must be refused on both protocols — the
  fail-closed guarantee is checked, not assumed.
- **Seccomp hardening:** a deny-list filter (io_uring, bpf, perf_event_open,
  userfaultfd, kernel keyring, nested user namespaces, mount/kexec/module
  syscalls plus the new mount API, file handles — `open_by_handle_at`,
  `name_to_handle_at` — `quotactl`, `syslog`, `fanotify_init`, `vmsplice`,
  process-injection APIs — ptrace, `process_vm_readv/writev`, kcmp,
  `pidfd_getfd`, personality *changes* (the harmless `0xffffffff` query
  stays allowed) — and `ioctl(TIOCSTI/TIOCLINUX)`) is
  installed **by bwrap itself**, as the very last step before exec'ing the
  payload (`--add-seccomp-fd`, `--seccomp` on older bwrap): the shell, the
  socat bridge and the command inherit it from their first instruction —
  no in-sandbox helper or pre-filter execution window. The
  filtered process also runs as pid 1 (`--as-pid-1`), so no unfiltered bwrap
  reaper init remains inside (on Yama `ptrace_scope=0` systems that
  parent could otherwise be `/proc/1/mem`-injected, bypassing the filter);
  in the automatic terminal mode the pid-1 slot belongs to the bridge
  shell and the command runs as its filtered foreground child — that is
  what lets Ctrl-C reach commands with default signal handling.
  Note pid-1 semantics: long-lived commands that abandon children see
  zombies, and `kill 1` from inside is ignored unless handled.
  `socket()` is limited to `AF_UNIX`/`AF_INET`/`AF_INET6`/`AF_NETLINK`
  (AF_VSOCK bypasses netns isolation in VM guests on older kernels). ENOSYS
  where runtimes have fallbacks, EPERM elsewhere; foreign-ABI binaries are
  killed, thread group included. On bwrap >= 0.8, nested user namespaces
  are additionally disabled **at the kernel level**
  (`--disable-userns --assert-userns-disabled`: `max_user_namespaces` in a
  nested user namespace, verified) instead of relying only on the
  hand-typed syscall numbers — probed once per launch with the same
  namespace/pid flags as the real argv, and hosts where that combination
  cannot work (e.g. setuid bwrap without unprivileged user namespaces)
  keep running on the deny rules alone, with a note shown at most once a
  day. Fail-closed: every launch self-probes the compiled filter host-side
  first (the binary re-executes a probe child using kernel-derived
  `syscall.SYS_*` numbers; `unshare()`, `ioctl(TIOCSTI)`, `socket(AF_VSOCK)`,
  `personality(0)` and `ptrace()` must return EPERM while the `personality(0xffffffff)` query
  stays allowed — the hand-typed numbers are verified on
  this machine), and if
  the filter cannot be installed (bwrap < 0.4.1, unsupported
  architecture) the launcher refuses to run — `--no-seccomp` is the
  explicit opt-out (needed for
  debuggers (gdb/strace), `setarch`, perf, io_uring runtimes, unshare-based
  builders, keyring-using kerberos, nested containers). The syscall
  tables are cross-checked against kernel headers and a live filter probe
  by `internal/seccomp` tests, including checked-in bytecode fixtures
  for x86_64, aarch64 and riscv64.
- **Lifecycle:** if any component dies, everything dies (supervisor loop,
  `--die-with-parent`, and the in-process proxy) — even a SIGKILLed
  launcher takes the proxy with it.
- **Staged overlays (`--overlay`, the default):** bwrap (0.11) resolves overlay
  *sources* by **pathname** in its parent mount namespace, which would
  throw away the fd-pinning guarantee binds rely on — and its
  `--size` only applies to `--tmpfs`, not to overlay backing stores. sbox
  therefore launches a two-level arrangement. An unprivileged **staging
  bwrap** mirrors the host root read-only for its trusted setup runtime and
  mounts a private tmpfs at `/tmp`. Every mount source gets an independent
  mountpoint under `/tmp/sbox-stage`: validated pins are mounted from their
  descriptors, overlay lowers are read-only, and ordinary binds retain their
  requested modes. Host-side renames cannot redirect these mountpoints.
  A separate **size-bounded tmpfs** (the shared `--overlay-size` budget) holds
  fresh upper/work directories per overlay. The **real sandbox bwrap** builds
  the final root from these staged sources and overlays the staged lowers.
  Overlay writes disappear with the sandbox; explicit writable binds still
  persist writes to their host sources. This is not a snapshot: host edits
  within a source remain visible.
  The seccomp filter travels as staged bytes (`--file`); a fixed trusted
  shell bridge opens them as fd 3, and the real bwrap installs the filter as
  its last step before exec. The payload shell, proxy bridge, command and
  descendants are filtered from their first instruction, with `--as-pid-1`
  and `--new-session` retained. Staging paths (`/tmp/sbox-stage`, the pivot
  leftovers) and setup descriptors never reach the payload. The complete
  arrangement is probed once per launch using the same system runtime mounts,
  network mode, namespace flags and seccomp filter. Hosts that cannot run it
  (including blocked nested user namespaces or unavailable unprivileged
  overlayfs) get a hard refusal with probe diagnostics, never a path-based
  fallback.
- **Single-bwrap overlays (`--overlay-mode single`):** the same source validation
  runs first, then a single bwrap uses `--overlay-src PATH --tmp-overlay PATH`.
  It reopens the source pathname: a host process replacing or renaming that path
  between validation and mounting can expose a different, unvalidated tree.
  Use this mode only with a trusted, stable source path. Validation descriptors
  are released and never passed to the child; ordinary binds still use pinned
  descriptors. Writes remain disposable. The backing tmpfs uses the kernel's
  default limit, with **no sbox storage budget**; `--overlay-size` is rejected.
  Seccomp, namespace/session flags and network policy remain enabled. This mode
  has its own launch probe and warning on every run. It avoids the second bwrap
  namespace setup, without changing host policy or using sudo. It is never an
  automatic fallback from staged mode.
- **Output filtering (`--filter-output`):** raw sandbox output normally reaches
  the host terminal, and a payload can print escape sequences the terminal
  *emulator executes* — OSC 52 rewrites the clipboard, device queries elicit
  answerback replies, cursor/erase sequences can forge already-reviewed
  output, SGR 8 (conceal) hides text. With the flag, bwrap's stdin/stdout/
  stderr become a host-side pty **slave** (the real host terminal fd never
  enters the sandbox), and everything read from the master passes an
  **allowlist** before it reaches the host terminal: printable text,
  `\n`/`\r`/`\t` and SGR color/style sequences (`[0-9;]{0,64}` params,
  conceal stripped) pass; OSC/DCS/APC/PM/SOS strings, non-SGR CSI,
  2-byte ESC sequences, remaining C0/C1 controls and bidi/zero-width
  characters are dropped. Unterminated sequences are held across read
  boundaries and dropped past 4096 bytes. A bare `\r` passes by default —
  which also lets payload output *visually overwrite the current line*
  after you read it; `--strict-crlf` (implies `--filter-output`) drops
  `\r` unless followed by `\n`, at the cost of progress bars. The host
  tty runs raw while the sandbox lives (stdin and SIGWINCH forwarded,
  termios restored on exit); **non-tty stdin (a pipe, file, `/dev/null`)
  is inherited directly** instead, so binary data and long lines
  round-trip byte-exact (`tar c . | sbox --filter-output -- tar x`).
  The pty also merges stdout and stderr, so host-side redirection cannot
  separate payload stderr. Redirection inside the sandbox still works.
  ONLCR translates `\n` to `\r\n` (also in redirected
  output). A closed stdout or stderr pipe does not terminate the launcher;
  it continues supervising and restores the terminal during cleanup.

## Security model

- **Default-deny.** A destination is checked against the allowlist *before
  anything else*; hostnames of denied destinations are never resolved — there
  is no DNS side channel (no `<data>.evil.com` exfiltration through lookups).
- **SSRF guard.** Allowed hostnames are resolved host-side; answers in
  private, loopback, link-local, CGNAT, multicast or reserved ranges are
  rejected, so an allowed name cannot reach host or LAN services (including
  `169.254.169.254`). IPv4-mapped IPv6, NAT64 and 6to4 addresses are
  checked against their embedded IPv4 address, including CGNAT. Explicit
  `-a IP/CIDR` entries deliberately bypass this
  guard — use them with care — and so does `-a NAME!private` for that one
  name (internal mirrors on the `$no_proxy` direct route; explicit intent,
  same trade-off).
- **One request per plain-http connection.** Forwarded (absolute-form)
  requests always have `Host` rewritten from the checked URL and emitted
  first; header names must be valid tokens (no obs-fold, no `Host :`),
  `Transfer-Encoding` is refused and only an unambiguous `Content-Length`
  body is forwarded. The origin is half-closed when the transport supports it
  (TLS upstreams do not); a pipelined second request cannot smuggle its own
  `Host` upstream. Responses are
  forwarded while the body is being uploaded, including `100 Continue` and
  early rejections. Upstream handshake buffering preserves any initial
  tunnel data sent with the handshake response. TLS `CONNECT`
  tunnels stay opaque (the documented domain-fronting limit).
- **Loud, not wide.** Catch-all entries (`*`, `0.0.0.0/0`, effectively-global
  CIDRs) and CIDRs with host bits set (`203.0.113.7/24`) are rejected loudly
  instead of being widened or silently allowed; single-label entries
  (`-a com` — a whole TLD) are warned about.
- **Ports** are unrestricted unless an entry carries `:port`.
- **The allowlist is also an exfiltration channel.** Suffix matching means
  `-a github.com` allows *pushing* to (and gisting from) any repo of yours,
  not just cloning; multi-tenant domains (`amazonaws.com`, `github.io`,
  `cloudfront.net`, `pages.dev`, ...) allow attacker-controlled hosts under
  the same suffix. With `--home`, everything in `$HOME` can leave through
  any allowed host. Keep allowlists minimal and scoped (`:port` helps).

### Trust decisions — read before using

- The **cwd is mounted read-write when it is a normal directory**:
  sandboxed code can plant `.git/hooks`, Makefiles, `.envrc` or
  `package.json` scripts that execute on the host later — that is the
  default persistence trade-off. Use `--ro-cwd` (plus a `-b` for a
  build-output directory) or `-r "$PWD"` for untrusted code. **A cwd
  inside `$HOME` is not mounted at all without `--home`** (the sandbox
  `$HOME` is a tmpfs; sbox falls back to `/tmp` with a note) — pass
  `--home`, or an explicit `-b "$PWD"` / `-r "$PWD"` if you want it.
  Cwds are never auto-mounted when they cover protected paths
  (`/etc`, `/usr`, `/run`, ...), lie inside `/proc`/`/sys`/`/dev`, or hit
  the same control-socket rules as
  `-b` (`cd /tmp/.X11-unix`, an LXD or tmux socket dir, or a directory
  containing a Unix socket): a **warning** fires and the command runs
  with the sandbox's `/tmp` as its working directory — never silently
  somewhere you did not intend. `--bind-socket "$PWD"` opts a
  socket-bearing cwd back in **read-write** for a plain directory
  (connect-only ground opts back in read-only; or `-r "$PWD"
  --bind-socket "$PWD"` to force read-only).
  For untrusted work consider an alias that makes the safe choices
  defaults: `alias sbox='sbox --ro-cwd --filter-output'`.
- **Read-write binds of `$HOME` children are host code execution at next
  login/session**: shell rc/session files (`~/.bashrc`, `~/.profile`,
  `~/.xprofile`, `~/.xsessionrc`, ...), `~/.ssh/authorized_keys`,
  systemd user units, XDG autostart entries and `environment.d`,
  `~/.local/share/applications` (`.desktop` `Exec=`), `~/.config/nvim`,
  and the PATH dirs `~/.local/bin`, `~/.cargo/bin`, `~/go/bin` each run
  as you sooner or later. Covering any of them with a **read-write**
  mount — `-b`, or a `--bind-socket` directory (which mounts rw) —
  produces a loud warning naming the paths — in **both directions**, so
  `-b ~/.local/bin/mytool` (a file on your PATH) warns exactly like
  `-b ~/.local/bin`. Prefer `-r` or a narrower bind.
- **Whole home directories expose credentials and application state.**
  Direct binds and overlays refuse sources covering `$HOME`, `~/.ssh`,
  `~/.config` or `~/.local`, including the resolved roots of symlinked
  directories. The exception is `--home -b "$HOME"`, where the read-write
  bind resolves to exactly the home directory. Individual files and
  subdirectories can pass normal bind
  validation, for example `-r ~/.ssh/known_hosts` or `-r ~/.config/nvim`.
- **Bind validation cannot be raced**: validation is fd-first — user
  binds, the cwd mount and `--home` are resolved to realpaths, pinned as
  `O_PATH` descriptors (component-by-component `openat` walk that
  refuses every symlink — the input is fully resolved, so a symlink
  means something was swapped), checked on the pinned object (socket
  shape, contains-socket scan, and the kernel's own `/proc/self/fd`
  view must still name the validated path), and handed to bwrap
  (>= 0.10) via `--bind-fd`/`--ro-bind-fd` as exactly those fds — a
  concurrent sandbox sharing a writable directory cannot swap a path
  component between check and mount. Only the fds the bwrap argv names
  reach the sandbox (a refused cwd's pin is closed, never inherited —
  a stray `O_PATH` fd would be the CVE-2024-21626 escape), and a
  missing `-b`/`-r` source is a hard error rather than a racy
  path-form fallback. Older bwrap falls back to path-based binds with a
  note (that residual window is why the pinned form is preferred).
- `--home` exposes the real `$HOME`: `~/.bashrc`, `~/.local/bin` and any agent
  sockets in it run with your full identity.
- `--ssh-agent` grants **the signing authority of every key in the host
  agent**: any code in the sandbox can authenticate as you wherever the
  network policy allows. The sandbox gets a filtering proxy, not the
  socket: identity listing, signing and OpenSSH session binding pass
  through, while adding/removing keys (`ssh-add -D`), locking (`-x`) and
  other agent management are refused locally — the shared agent's state
  is not sandbox-writable. One signature at a time per sandbox, without
  queuing: a second sign while another is pending (approval, a
  hardware-token touch, or cleanup of a canceled dialog) fails
  immediately and cancels a pending approval; the cutoff is arrival
  order of complete, well-formed requests. Session bindings live on the
  client connection's dedicated upstream, so destination constraints
  (`ssh-add -h`) keep working through the proxy; a broken upstream ends
  that connection. `--ssh-agent-confirm` adds one host askpass approval
  per signature (prompt: the key's SHA256 fingerprint); the helper is
  resolved to an absolute host path at startup — an explicit relative
  `$SSH_ASKPASS` is anchored to the launcher's directory, a bare name
  is a `$PATH` lookup only and never the current directory. A denial,
  timeout, sandbox exit, canceled dialog or client disconnect leaves
  the request unsigned — the disconnect is detected even while the
  sandbox client's whole request pipeline is wedged behind the pending
  approval (a session whose hangup watcher cannot operate is closed
  rather than left without disconnect detection, and an approval that
  lands after the disconnect is observed commits nothing). For
  untrusted work, still prefer a dedicated agent holding only the
  needed key with `ssh-add -c`/`-h`.
- ssh destinations need `known_hosts`: with a tmpfs home and no interactive
  terminal, host-key prompting fails closed — pass
  `-r ~/.ssh/known_hosts` (or pin hosts in your own `~/.ssh/config`, which
  wins per-option).
- `--gui` passes through Wayland and X11. **X11 is effectively an escape**:
  any client can log keystrokes, capture the screen *and inject input*
  (XTEST/SendEvent — e.g. type into your terminal, which is host command
  execution). Treat X11 passthrough as unsandboxed; prefer Wayland.
- Binding host control sockets via `-b`/`-r` is refused outright — by name
  (`docker.sock`, `containerd`, `podman`, `crio`, D-Bus, `systemd`,
  `libvirt`, `snapd`, `tailscaled`, `incus`/LXD, X11, `tmux`, `gnome-keyring`,
  `gpg-agent`, pipewire, 1Password, Docker Desktop/colima in `$HOME` —
  parent dirs *and* sibling files in known control dirs included), and by
  **shape**: any socket file, anything under `/run`, `/var/run` or
  `$XDG_RUNTIME_DIR`, and any directory containing a Unix socket (bounded
  scan — that closes the "project dir with a dev-server socket" case
  outside `/run`). Each is a trivial full escape. `--bind-socket PATH`
  is the explicit per-path opt-in for the shape/scan rules —
  never for a read-write mount of connect-only ground; known control
  sockets and protected paths stay refused. Paths **inside `/proc`,
  `/sys` or `/dev`** are refused under every flag with no opt-in:
  `/proc/<pid>/root`, `/proc/<pid>/fd`, `/dev/pts`, ... are host escapes
  (magic links resolve in the host task's context; the sandbox already
  gets a fresh, safe `/proc` and `/dev`). `--home` (and
  `-b ~` with it) binds the whole home by design — known control sockets
  inside `$HOME` produce a note, not a refusal.
- `--net` shares the host network namespace: the allowlist is **not** enforced,
  and host loopback services and abstract Unix sockets (D-Bus, X11, ...) become
  reachable. Only use it for trusted work.
- **`--overlay` protects integrity, not confidentiality.** The overlaid tree
  stays fully *readable* — an overlay only stops *writes* from reaching it —
  and it is **not a snapshot**. In staged mode, the pinned lower layer keeps
  working if the source is renamed or deleted on the host mid-run, but concurrent host edits
  *inside* the source tree are visible through the merged view with undefined
  behavior, so keep the underlying tree stable while the sandbox runs. The
  staged mode's writable layer lives on one size-bounded tmpfs shared by all overlays
  (`--overlay-size`, default 1 GiB): past the cap, writes fail with `ENOSPC`
  — they can never fall back onto the host tree, which is only ever mounted
  read-only in the whole arrangement. The cap does not limit total process
  memory, CPU or PIDs. Single mode has no configurable cap and accepts a
  check-to-mount pathname race, as described above. Both modes refuse protected paths, control
  sockets, socket-bearing trees and runtime dirs (no `--bind-socket`-style
  opt-in exists for them), on duplicates or nesting, and when they overlap
  `--home` or any explicit bind — one view per path. Persistence and
  exporting changes out of an overlay are deliberately out of scope for this
  first version.

## Known limits

Design trade-offs, not bugs:

- `-b`/`-r` enforce the protected-path and socket rules above. Other
  paths are handed over as requested, including the launcher's
  `/tmp/sbox.*` work directory. Upstream credentials remain in memory.
- No resource limits (CPU/memory/PID/fds) inside the sandbox; the boundary is
  bwrap's namespaces plus the seccomp deny-list. `--overlay-size` bounds only
  the overlay writable store, not process memory.
- No domain-fronting protection: an allowed CDN host may serve many origins.
- With `--upstream`, the destination reaches the upstream as a literal IP
  (`CONNECT 1.2.3.4:443`), never the hostname — hostname-based policy on that
  proxy cannot work, and some proxies reject IP CONNECT targets.
- The proxy has no connection caps, idle timeouts or header-count limits;
  CONNECT/SOCKS tunnels have no TCP half-close (the forwarded plain-http
  path *is* one-shot — declared body, then a half-close except through TLS).
  Only the first resolved address is tried when chaining through an upstream.
- `--filter-output` removes cursor positioning and other controls used by full-screen
  editors and tmux, so leave it off for those applications. The private controlling
  terminal supports job control and Ctrl-C; an application that disables terminal
  signal handling receives Ctrl-C as input instead. The filter is an allowlist: other non-printable
  characters (NBSP, soft hyphen, ...) are dropped too, and an unterminated
  OSC/DCS swallows following output until its terminator or the 4096-byte cap
  (fail-safe: less is displayed, never more). Hidden text is **not** prevented
  beyond SGR 8 conceal: matching foreground/background colors
  (e.g. `\x1b[30;40m` black-on-black, truecolor fg==bg) hide text just as
  well — review with colors off if it matters. If the host terminal is not in
  UTF-8 mode while the filter emits UTF-8, continuation bytes of multibyte
  characters can be read as raw C1 controls (niche misconfiguration).

## Development

The implementation and tests use only Go's standard library. Run from the
repository root:

```sh
go vet ./...
go test ./...
CGO_ENABLED=0 go build ./...
go test -race ./...
```

The race detector needs a C toolchain; the installed static binary does not.
Tests use local TCP/Unix sockets and PTYs. Namespace smoke tests need a host
that permits unprivileged user namespaces; the live overlay boundary tests
additionally need bwrap >= 0.11 and a kernel with unprivileged overlayfs
(>= 5.11) — they skip elsewhere, so run them on a capable host before
shipping overlay changes. The syscall cross-checks skip
unavailable foreign architecture headers or `ausyscall`; the golden bytecode,
interpreter and native policy tests always run. No external reference
implementation is required.

See [AGENTS.md](AGENTS.md) for architecture and security invariants.
