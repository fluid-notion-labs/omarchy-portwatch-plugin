#!/usr/bin/python3
"""Print bind events for this user that could need a firewall rule (non-loopback)."""
import json, os, socket, ipaddress

s = socket.socket(socket.AF_UNIX); s.connect("/run/portwatch/events.sock")
for line in s.makefile():
    ev = json.loads(line)
    if ev["uid"] != os.getuid():
        continue
    if ipaddress.ip_address(ev["addr"]).is_loopback:
        continue
    print(f'{ev["comm"]} (pid {ev["pid"]}) listens on {ev["addr"]}:{ev["port"]}', flush=True)
