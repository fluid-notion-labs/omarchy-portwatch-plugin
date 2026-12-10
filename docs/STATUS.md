# Status, context and next steps

Remote: https://github.com/fluid-notion-labs/omarchy-portwatch-plugin (public, branch `main`).
Design and limits: [DESIGN-BPF.md](DESIGN-BPF.md). Scope is TCP only for now (commit 43e5cad).

## Verified (in a VM: Omarchy 4.6.0, kernel 7.3.6-11-omarchy, bpftrace 0.27.1, Python 3.14)

- `prototype/events.bt`: `sock:inet_sock_set_state` (TCP LISTEN) and `kprobe:inet_bind`/`inet6_bind` (UDP).
- `prototype/portwatchd.py`: per-uid delivery by `SO_PEERCRED`, `/proc/net` scan on client connect,
  10 s dedupe, `::ffff:` mapping.
- `sudo python3 tests/test_portwatch.py` prints PASS (two runs).

## How the VM test was run (the VM is gone; a new one is being set up)

- Guest: user `omarchy`, sudo password `omarchy`, ssh forwarded to host port 2222.
- Copy files: `tar c prototype tests | ssh ... 'mkdir ~/pw && tar x -C ~/pw'`; run
  `cd ~/pw; echo omarchy | sudo -S -p "" python3 tests/test_portwatch.py`.
- Guest has `bpftrace`, `python3`, `ss`, `ip`, `unshare`.

## Gotchas

- Init netns inode is hard-coded in `events.bt` (`4026531833` in that VM). Check `/proc/self/ns/net` on each new kernel/VM; it may differ.
- `unshare -n` as a normal user fails (EPERM) in the guest; the test makes the netns as root.
- bpftrace needs about 1 s to compile; the test waits 8 s. Stdout to a file is buffered; use SIGINT to flush.
- `bpftrace -l` needs root for kprobes.
- The `tracepoint:...inet_sock_set_state/cond/` filter with a BTF cast in the predicate failed to parse in a one-liner; the working probe uses the predicate on `args` only and checks netns in the body.
- Scan events have no pid/comm.

## Not verified

- Real containers (docker/podman), other kernels, name stability of `inet_bind`, cgroup `bind4/bind6` hook.
- Anything about ufw on Omarchy (not looked at yet).

## Rejected / decided

- No Rust, no nightly. Flavour A (bpftrace + Python) now; C probe + stable loader later (see DESIGN-BPF.md).
- BPF LSM rejected as too intrusive.

## Next: ufw plan (not started; check each step in a VM)

1. Inspect ufw: `ufw status verbose`, `ufw show added`, `/etc/ufw/user.rules` readability, whether ufw is active.
2. Root helper `portwatch-ufw` takes only integer port + proto `tcp`. Open: `ufw allow <port>/tcp comment omarchy-portwatch`. Close: delete that rule. Event data never goes into a command.
3. State file (root-owned) with expiry times; reconcile at service start, so timed rules survive reboot.
4. Daemon marks events blocked/allowed; client only gets blocked ones.
5. Consent through `pkexec` and the Approve toast of `omarchy-passwordless-approval-plugin` (one request at a time).
6. Tests in the VM for rule check and open/expire.

## Open questions

- Can ufw rules be read without root here? Otherwise ask via pkexec.
- Should the plugin only notify, not open? Opening is a security decision.
- Repo/package home (own repo vs. Omarchy upstream proposal).
