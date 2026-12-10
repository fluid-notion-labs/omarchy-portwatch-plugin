#!/usr/bin/python3
"""Run in the Omarchy VM as root: sudo python3 tests/test_portwatch.py
Starts the daemon, opens listeners (as uid 1000 and as root), checks what uid 1000's client prints."""
import os, socket, subprocess, sys, time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
USER = 1000

def listener(fam, typ, addr, port, listen):
    s = socket.socket(fam, typ); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((addr, port))
    if listen:
        s.listen()
    return s

def as_user(fn, *a):
    pid = os.fork()
    if pid == 0:
        os.setuid(USER); fn(*a); os._exit(0)
    return pid

def user_listeners():
    return [listener(socket.AF_INET, socket.SOCK_STREAM, "0.0.0.0", 8001, 1),
            listener(socket.AF_INET, socket.SOCK_STREAM, "127.0.0.1", 8002, 1),
            listener(socket.AF_INET, socket.SOCK_DGRAM, "0.0.0.0", 9001, 0),
            listener(socket.AF_INET6, socket.SOCK_STREAM, "::", 8003, 1),
            listener(socket.AF_INET, socket.SOCK_STREAM, "0.0.0.0", 8004, 0),
            listener(socket.AF_INET6, socket.SOCK_STREAM, "::ffff:0.0.0.0", 8006, 1)]

def hold(fn):
    def run():
        keep = fn(); time.sleep(4)
    return run

def reopen_same_port():
    for _ in range(2):
        listener(socket.AF_INET, socket.SOCK_STREAM, "0.0.0.0", 8007, 1).close(); time.sleep(0.3)

def netns_and_root_listeners():
    subprocess.run(["unshare", "-n", "python3", "-c",
                    "import socket;s=socket.socket();s.bind(('0.0.0.0',8005));s.listen();"
                    "u=socket.socket(2,2);u.bind(('0.0.0.0',9003))"])
    keep = listener(socket.AF_INET, socket.SOCK_STREAM, "0.0.0.0", 8008, 1); time.sleep(4)

daemon = subprocess.Popen([sys.executable, os.path.join(ROOT, "prototype/portwatchd.py")])
try:
    time.sleep(8)
    pre = as_user(hold(lambda: [listener(socket.AF_INET, socket.SOCK_STREAM, "0.0.0.0", 8000, 1)]))
    time.sleep(1)
    client = subprocess.Popen([sys.executable, os.path.join(ROOT, "prototype/portwatch-client.py")],
                              user=USER, stdout=subprocess.PIPE, text=True)
    time.sleep(2)
    kids = [as_user(hold(user_listeners)), as_user(reopen_same_port)]
    netns_and_root_listeners()
    time.sleep(1)
    client.terminate()
    out = client.communicate(timeout=5)[0]
finally:
    daemon.terminate()

print(out)
want = ["0.0.0.0:8000/tcp", "0.0.0.0:8001/tcp", "0.0.0.0:9001/udp", ":::8003/tcp", "0.0.0.0:8006/tcp"]
absent = ["8002", "8004", "8005", "9003", "8008"]
fail = [f"missing {w}" for w in want if w not in out]
fail += [f"unexpected {p}" for p in absent if f":{p}/" in out]
if out.count(":8007/tcp") != 1:
    fail.append(f"8007 expected once, got {out.count(':8007/tcp')}")
print("FAIL: " + "; ".join(fail) if fail else "PASS")
sys.exit(bool(fail))
