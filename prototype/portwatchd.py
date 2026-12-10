#!/usr/bin/python3
"""Root forwarder: runs events.bt under bpftrace and sends each user only that user's
non-loopback listen/bind events as JSON lines on a world-connectable unix socket.
The user is identified with SO_PEERCRED. A new client first gets a fresh scan of /proc/net."""
import asyncio, ipaddress, json, os, socket, struct, sys, time

DIR = "/run/portwatch"
SOCK = DIR + "/events.sock"
PROBE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "events.bt")
DEDUPE_SECONDS = 10
clients = {}
last_sent = {}

def normalize(addr):
    ip = ipaddress.ip_address(addr)
    if ip.version == 6 and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    return ip

def make_event(uid, proto, addr, port, pid=None, comm="?"):
    ip = normalize(addr)
    if ip.is_loopback or port == 0:
        return None
    return {"uid": uid, "pid": pid, "proto": proto, "family": "v%d" % ip.version,
            "addr": str(ip), "port": port, "comm": comm}

def decode_addr(hexaddr):
    raw = bytes.fromhex(hexaddr)
    if len(raw) == 4:
        return socket.inet_ntop(socket.AF_INET, raw[::-1])
    words = [raw[i:i + 4][::-1] for i in range(0, 16, 4)]
    return socket.inet_ntop(socket.AF_INET6, b"".join(words))

def scan():
    for name, proto, state in (("tcp", "tcp", "0A"), ("tcp6", "tcp", "0A"),
                               ("udp", "udp", "07"), ("udp6", "udp", "07")):
        with open("/proc/net/" + name) as f:
            next(f)
            for line in f:
                c = line.split()
                if c[3] != state:
                    continue
                addr, port = c[1].split(":")
                ev = make_event(int(c[7]), proto, decode_addr(addr), int(port, 16))
                if ev:
                    yield ev

def send(ev):
    msg = (json.dumps(ev) + "\n").encode()
    for w, uid in list(clients.items()):
        if uid == ev["uid"]:
            w.write(msg)

def publish(ev):
    key = (ev["uid"], ev["proto"], ev["addr"], ev["port"])
    now = time.monotonic()
    if now - last_sent.get(key, -DEDUPE_SECONDS) < DEDUPE_SECONDS:
        return
    last_sent[key] = now
    send(ev)

async def on_client(reader, writer):
    cred = writer.get_extra_info("socket").getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
    uid = struct.unpack("3i", cred)[1]
    for ev in scan():
        if ev["uid"] == uid:
            writer.write((json.dumps(ev) + "\n").encode())
    clients[writer] = uid
    try:
        await reader.read()
    finally:
        del clients[writer]
        writer.close()

async def pump():
    p = await asyncio.create_subprocess_exec("bpftrace", PROBE, stdout=asyncio.subprocess.PIPE,
                                             stderr=asyncio.subprocess.DEVNULL)
    async for raw in p.stdout:
        f = raw.decode(errors="replace").rstrip("\n").split("\t", 8)
        if len(f) != 9 or f[0] != "EV":
            continue
        ev = make_event(int(f[3]), f[5], f[6], int(f[7]), pid=int(f[2]), comm=f[8])
        if ev:
            publish(ev)
    sys.exit(f"bpftrace exited with {await p.wait()}")

async def main():
    os.makedirs(DIR, exist_ok=True)
    os.chmod(DIR, 0o755)
    if os.path.exists(SOCK):
        os.unlink(SOCK)
    server = await asyncio.start_unix_server(on_client, SOCK)
    os.chmod(SOCK, 0o666)
    async with server:
        await pump()

asyncio.run(main())
