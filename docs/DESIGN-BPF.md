# omarchy-portwatch-plugin: detect "an app wants a port open" with eBPF (design note)

Status: **idea + working prototype, not part of the approval plugin**. Prototype source is in
[../prototype/](../prototype/). Nothing here is verified outside one throwaway
Omarchy 4.6.0 VM (kernel 7.3.6, `bpftrace` 0.27). The consumer of the consent step is the
sibling repo `omarchy-passwordless-approval-plugin` (Approve toast).

## Scope decision

TCP only for now (decided by the maintainer). The UDP probe stays in the prototype for later but
its events are not acted on; the open UDP issues are listed below.

## Goal

When a program run by the user starts listening on a non-loopback address, and the firewall
(`ufw`, default deny incoming on Omarchy) has no rule for that port, tell the user and offer
"Open for N minutes / Deny". Opening needs root, so it goes through the polkit Approve toast
(`pkexec ufw allow ...`). Loopback never needs a rule: `/etc/ufw/before.rules` has
`-A ufw-before-input -i lo -j ACCEPT`.

## Current prototype (flavour A: bpftrace + Python)

```
events.bt (bpftrace, root) --stdout TSV--> portwatchd.py (root) --JSON lines--> /run/portwatch/events.sock (0666)
                                                                                    |
                                          portwatch-client.py (user)  <-------------+  daemon sends only the peer's uid
```

- Probe `prototype/events.bt`: `tracepoint:sock:inet_sock_set_state` (newstate TCP_LISTEN, protocol
  TCP) and `kprobe:inet_bind` / `inet6_bind` (socket protocol UDP). Both are limited to the host
  network namespace by comparing `sk->__sk_common.skc_net.net->ns.inum` with the init netns inode.
- Daemon: identifies each client with `SO_PEERCRED` and sends only that uid's events; drops
  loopback and port 0; maps `::ffff:a.b.c.d` to IPv4; suppresses repeats of the same
  (uid, proto, addr, port) for 10 s; on client connect sends a fresh scan of `/proc/net/{tcp,tcp6,udp,udp6}`
  (TCP state LISTEN, UDP state 7) filtered to that uid. Scan events have no pid/comm (`?`).
- Test: `sudo python3 tests/test_portwatch.py` in the VM. **Verified in VM** (Omarchy 4.6.0, kernel
  7.3.6, bpftrace 0.27.1): PASS.
- Why this flavour first: Omarchy is bash + Python + QML (about 364 of ~400 sampled `bin/`
  scripts are bash, 34 are Python, no Rust or BPF found in `/usr/share/omarchy`; its own polkit
  plugin ships a Python helper, `requester.py`). `bpftrace` is a normal repo package.

### Limits of the first prototype, and their status

| # | Limit | Status |
|---|---|---|
| 1 | TCP and UDP not distinguishable | **Fixed** (verified in VM): events carry `proto`. |
| 2 | Fired on `bind`, not `listen` | **Fixed for TCP** (verified): bound-only TCP port 8004 is not reported. UDP has no listen state, so any UDP `bind` to a non-zero port is reported (it may still fail later, e.g. EADDRINUSE: the hook runs before the bind). |
| 3 | No initial scan | **Fixed** (verified): a listener opened before the client connected is reported from `/proc/net`. Done per client connect rather than once at start, so it is always current. Scan events lack pid and comm. |
| 4 | Socket readable by all of `wheel` | **Fixed** (verified): socket is 0666 in a 0755 dir, the daemon filters by `SO_PEERCRED` uid. A root-owned listener was not delivered to uid 1000. |
| 5 | Network namespaces ignored | **Fixed for the tested case** (verified): a listener in an `unshare -n` netns (TCP 8005, UDP 9003) was not reported. The scan reads the daemon's own netns only. Not tested: real containers (podman/docker), whose published ports appear as host-side listeners (docker-proxy or netavark/nft DNAT), not as binds. |
| 6 | bpftrace compile time, needs BTF | Still open (about 1 s start; the test waits 8 s to be safe). |
| 7 | No ufw check, no open/close | Still open (not in scope of this step). |
| 8 | Dedupe and IPv4-mapped IPv6 | **Fixed** (verified): `::ffff:0.0.0.0` is reported as `0.0.0.0`; open/close/open on one port within 10 s gives one event. |

### What was learned

- `inet_sock_set_state` carries sport, family, protocol, saddr/saddr_v6, but not the netns; the
  netns is read from `skaddr` through BTF (`struct sock`). Pid, uid, comm are those of the process
  calling `listen()`, because the state change happens in its context.
- The init netns inode is `4026531833` (`0xEFFFFFF9`) on this kernel, not a value to guess: read
  `/proc/self/ns/net`. It is a fixed kernel constant, so it is hard-coded in the probe.
- `kprobe:inet_bind` and `inet6_bind` exist and `((struct socket *)arg0)->sk->sk_protocol` works
  under bpftrace. `fentry:inet_bind` also lists but was not used. `udp_lib_get_port` was not tried.
- bpftrace buffers stdout when it writes to a file; kill it with SIGINT (not SIGKILL) to flush. A pipe (as the daemon uses) is fine.
- `unshare -n` as a normal user fails here (EPERM); the test creates the netns as root.
- `SO_PEERCRED` is read from the accepted asyncio transport's socket.

## Roadmap to a robust version

### 1. Better kernel hooks (the first two rows were tried, see above; the rest not)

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

- Initial scan and per-user delivery via `SO_PEERCRED`: done in the prototype (see above).
- Systemd unit hardening: `NoNewPrivileges`, `ProtectSystem=strict`, `ProtectHome`, `PrivateTmp`,
  `CapabilityBoundingSet=CAP_BPF CAP_PERFMON` (+ `CAP_SYS_RESOURCE` on older kernels), restricted
  address families. Needs verification; BPF loading may need more.
- Dedupe by (uid, proto, addr, port) and host-netns filter: done. Still open: a longer-term rate limit and per-app "never ask again".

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

- Is `kprobe:inet_bind` stable across kernels (renamed `inet_bind_sk` appears in the list)? Only 7.3.6 tested. A cgroup `bind4/bind6` hook would be a stable API but was not tried.
- Repo and package home for this (separate repo, or Omarchy upstream proposal).
- Does the Omarchy ufw setup allow reading rules without root, or do we always go via pkexec?
- Should the plugin offer "open" at all, or only notify? Opening is a security decision.
