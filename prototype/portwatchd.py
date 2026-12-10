#!/usr/bin/python3
"""Root forwarder: runs bind.bt under bpftrace and broadcasts bind events as JSON lines
on a unix socket readable by group wheel."""
import asyncio, grp, json, os, sys

DIR = "/run/portwatch"
SOCK = DIR + "/events.sock"
PROBE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "bind.bt")
clients = set()

async def on_client(reader, writer):
    clients.add(writer)
    try:
        await reader.read()
    finally:
        clients.discard(writer)
        writer.close()

async def pump():
    p = await asyncio.create_subprocess_exec("bpftrace", PROBE, stdout=asyncio.subprocess.PIPE,
                                             stderr=asyncio.subprocess.DEVNULL)
    async for raw in p.stdout:
        f = raw.decode(errors="replace").rstrip("\n").split("\t", 6)
        if len(f) != 7 or f[0] != "BIND":
            continue
        ev = {"pid": int(f[1]), "uid": int(f[2]), "family": f[3], "addr": f[4], "port": int(f[5]), "comm": f[6]}
        msg = (json.dumps(ev) + "\n").encode()
        for w in list(clients):
            w.write(msg)
    sys.exit(f"bpftrace exited with {await p.wait()}")

async def main():
    gid = grp.getgrnam("wheel").gr_gid
    os.makedirs(DIR, exist_ok=True)
    os.chown(DIR, 0, gid); os.chmod(DIR, 0o750)
    if os.path.exists(SOCK):
        os.unlink(SOCK)
    server = await asyncio.start_unix_server(on_client, SOCK)
    os.chown(SOCK, 0, gid); os.chmod(SOCK, 0o660)
    async with server:
        await pump()

asyncio.run(main())
