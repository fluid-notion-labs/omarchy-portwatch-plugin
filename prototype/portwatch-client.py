#!/usr/bin/python3
"""Print the listeners the daemon reports for this user (the daemon sends only our uid)."""
import json, socket

s = socket.socket(socket.AF_UNIX); s.connect("/run/portwatch/events.sock")
for line in s.makefile():
    ev = json.loads(line)
    print(f'{ev["comm"]} (pid {ev["pid"]}) listens on {ev["addr"]}:{ev["port"]}/{ev["proto"]}', flush=True)
