# Status and next steps

- Done and verified in the VM (Omarchy 4.6.0, kernel 7.3.6): probe, per-uid daemon, scan, dedupe, test.
  See DESIGN-BPF.md.
- Next: ufw logic (rule check, timed open/close helper via pkexec, state file). Not started.
  It needs a VM to check how ufw behaves on Omarchy.
- The earlier test VM (`/var/tmp/vm.CxvWMs`) is gone. A new one is needed for further tests.
- The repo has no remote. Nothing has been pushed.
