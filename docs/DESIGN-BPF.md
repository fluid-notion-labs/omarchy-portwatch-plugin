# omarchy-portwatch-plugin: detect "an app wants a port open" with eBPF (design note)

Status: **idea + working prototype, not part of the approval plugin**. Prototype source is in
[../prototype/](../prototype/). Nothing here is verified outside one throwaway
Omarchy 4.6.0 VM (kernel 7.3.6, `bpftrace` 0.27). The consumer of the consent step is the
sibling repo `omarchy-passwordless-approval-plugin` (Approve toast).

## Goal

When a program run by the user starts listening on a non-loopback address, and the firewall
(`ufw`, default deny incoming on Omarchy) has no rule for that port, tell the user and offer
"Open for N minutes / Deny". Opening needs root, so it goes through the polkit Approve toast
(`pkexec ufw allow ...`). Loopback never needs a rule: `/etc/ufw/before.rules` has
`-A ufw-before-input -i lo -j ACCEPT`.

## Current prototype (flavour A: bpftrace + Python)

```
bind.bt (bpftrace, root)  --stdout TSV-->  portwatchd.py (root)  --JSON lines-->  /run/portwatch/events.sock (root:wheel 0660)
                                                                                      |
                                                       portwatch-client.py (user) <---+   filters uid == self, drops loopback
```

- Probe: tracepoint `syscalls:sys_enter_bind`; reads the `sockaddr` (v4/v6), emits pid, uid,
  address, port, comm. Port 0 (ephemeral client binds) is dropped in the probe.
- Tested: public TCP, loopback TCP, public UDP, IPv6 `::`. The loopback one was filtered; the other
  three arrived at the client.
- Why this flavour first: Omarchy is bash + Python + QML (about 364 of ~400 sampled `bin/`
  scripts are bash, 34 are Python, no Rust or BPF found in `/usr/share/omarchy`; its own polkit
  plugin ships a Python helper, `requester.py`). `bpftrace` is a normal repo package.

### Known limits of the prototype

1. Cannot tell TCP from UDP (`sys_enter_bind` has no protocol). 8000/tcp and 9000/udp look alike.
2. Fires on `bind`, not `listen`. A bound-but-not-listening TCP socket is reported.
3. Misses listeners that existed before the service started (no initial scan).
4. The socket is readable by all of `wheel`; the client filters by uid, the server does not.
5. Does not look at network namespaces: a container binding in its own netns is reported as if
   it were on the host.
6. `bpftrace` compiles the script with LLVM at every start (a second or two) and needs BTF.
7. Does not check `ufw` rules; no open/close logic; no persistence of timed rules.

## Roadmap to a robust version

### 1. Better kernel hooks (not yet tried)

| Hook | Gives | Notes |
|---|---|---|
| `tracepoint:sock:inet_sock_set_state` (newstate = TCP_LISTEN) | Real TCP listen, sport, family | Exactly "listening", not "bound". Has `comm`/pid of the caller. |
| `fentry`/`kprobe` on `inet_bind` / `inet6_bind` (or `udp_lib_get_port`) | UDP binds; `sock->type`/protocol available | Needed for UDP, which has no listen state. |
| cgroup `BPF_CGROUP_INET4_BIND` / `INET6_BIND` (sockaddr hooks) | Protocol, address, port, cgroup of the caller; stable API | Can also **deny or rewrite** a bind, not only observe. Needs a cgroup attach point. |
| BPF LSM `socket_bind` / `socket_listen` | Same, with allow/deny | Needs `CONFIG_BPF_LSM` and `lsm=...,bpf` on the kernel command line. Probably too intrusive. |

Suggested minimum: `inet_sock_set_state` for TCP listen plus a bind hook for UDP, filtered to the
host network namespace (compare `net->ns.inum` with the init netns).

### 2. Probe and loader flavours

| Flavour | Kernel side | Userspace | Build needs | Verdict |
|---|---|---|---|---|
| A. `bpftrace` | script | Python/bash | `bpftrace` package only | Current. Fine for a first version. |
| B. C probe + `aya` loader | C, compiled to `.o` in CI | Rust, **stable** | `clang` in CI only; `aya` crate | Single static binary; no toolchain on the user's machine. `aya` can load any BPF ELF. |
| C. C probe + `libbpf-rs` / libbpf | C | Rust or C (skeleton via `bpftool gen skeleton`) | `clang`, `bpftool`, `libbpf` at build | Conventional CO-RE; what `foxingd` does. |
| D. Rust probe (`aya-ebpf`) | Rust | Rust | **nightly** Rust + `bpf-linker` | Rejected: too heavy for Omarchy. |
| E. Python + `bcc` | C-in-Python, runtime compile | Python | `bcc` + kernel headers on the machine | Runtime compiler dependency; not preferred. |

Decision for now: **A**. If a compiled daemon is wanted, **B or C with a C probe**: pre-build the
`.o` in CI, ship it in the package, no compiler on the user's machine. Avoid D.

### 3. Event transport

Replace stdout parsing with a BPF ring buffer (`BPF_MAP_TYPE_RINGBUF`, kernel 5.8+): fixed event
struct (pid, uid, netns, family, proto, addr, port, comm\[16\]), no text parsing, and a counter for
dropped events. With `bpftrace` this stays TSV; the struct arrives with flavour B/C.

### 4. Daemon

- Initial scan of `/proc/net/{tcp,tcp6,udp,udp6}` (or `ss -tulnH`) at start, so existing listeners
  are known; then BPF events keep it current.
- Deliver per user: accept with `SO_PEERCRED` and send only that uid's events (fixes limit 4), or
  create `/run/user/<uid>/portwatch.sock` per active user. Drop group-wide access.
- Systemd unit hardening: `NoNewPrivileges`, `ProtectSystem=strict`, `ProtectHome`, `PrivateTmp`,
  `CapabilityBoundingSet=CAP_BPF CAP_PERFMON` (+ `CAP_SYS_RESOURCE` on older kernels), restricted
  address families. Needs verification; BPF loading may need more.
- Rate-limit and dedupe by (uid, proto, addr, port); ignore events from containers' netns.

### 5. Policy and opening ports

- Read ufw state without root where possible (`/etc/ufw/user.rules` is root-only on this machine
  as far as seen; otherwise ask via the same pkexec path).
- Open only `<port>/<proto>`, validated as integers; **never** put `comm` or anything from the
  event into a command line. Tag rules `omarchy-portwatch` so they can be found and removed.
- Timed rules must survive reboot/crash: store expiry in a root-owned state file and reconcile at
  service start. Default to a short lifetime; "permanent" is an explicit user choice.
- Consent path: `pkexec ufw allow ...` through the Approve toast. Note the toast currently handles
  **one request at a time** (see README); a port prompt racing another `pkexec` would hit the
  Quickshell queue bug until the patch in `~/src/quickshell-patches/` is accepted or applied.

### 6. Fallback and portability

- No BTF or BPF disabled: fall back to polling `ss -tulnH` every 1 to 2 s from the same daemon,
  same event format. The prompt does not need sub-second latency.
- Kernels: Omarchy ships its own kernel with BPF/BTF enabled (checked: `CONFIG_BPF_SYSCALL`,
  `BPF_EVENTS`, `KPROBES`, `DEBUG_INFO_BTF`). Unprivileged BPF is off
  (`kernel.unprivileged_bpf_disabled=2`), hence a root daemon.

## Security notes

- The daemon is root and the probe is read-only observation; the risky parts are the socket
  permissions and anything that turns an event into a root action.
- A process name only names a process; any program can call itself anything (same caveat as the
  polkit plugin's requester helper).
- A hostile local process can create listeners to spam prompts; rate limiting and per-app
  "never ask again" belong in the plugin.

## Open questions

- Which hook gives the best TCP/UDP split with the least code (see section 1)? Untested.
- Repo and package home for this (separate repo, or Omarchy upstream proposal).
- Does the Omarchy ufw setup allow reading rules without root, or do we always go via pkexec?
- Should the plugin offer "open" at all, or only notify? Opening is a security decision.
