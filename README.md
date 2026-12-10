# omarchy-portwatch-plugin

Idea and prototype: notice when a program you run starts listening on a non-loopback port that
the firewall (`ufw`) does not allow, and offer to open it for a while, using the Approve toast
from `omarchy-passwordless-approval-plugin` for the root step.

Status: **design note + throwaway prototype only. Nothing is installable yet.**

- [docs/DESIGN-BPF.md](docs/DESIGN-BPF.md): goal, prototype, limits, and the roadmap (bpftrace now;
  C probe with a stable-Rust or C loader later; no Rust-nightly).
- [prototype/](prototype/): `events.bt` (bpftrace probe), `portwatchd.py` (root forwarder),
  `portwatch-client.py`. `tests/test_portwatch.py` runs in a throwaway Omarchy VM.
