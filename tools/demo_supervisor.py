#!/usr/bin/env python3
"""A stand-in for linmin-supervisor with made-up people, for screenshots.

It never starts Wine and never touches the network. Run it with its own runtime
directory, so that the real supervisor is left alone, and take pictures as
docs/RELEASING.md says:

    XDG_RUNTIME_DIR=/tmp/demo tools/demo_supervisor.py
"""

import json
import os
import socket
import sys
import time

VERSION = sys.argv[1] if len(sys.argv) > 1 else "0.0.0"


def person(number, alias, ms=None, online=True, **more):
    ip = f"26.10.20.{number}"
    return {"id": number, "alias": alias, "ip": ip, "online": online, "rtt_ms": ms, "applicant": False, **more}


def network(number, name, nodes, **more):
    flags = {"allow_without_password": False, "block_new_members": False, "props_known": True}
    rights = {"can_delete": False, "last_admin": False}
    return {"id": f"{number:032x}", "name": name, **flags, **rights, "nodes": nodes, **more}


FRIDAY = [
    person(2, "Ana", 14, admin=True),
    person(3, "BRUNO-PC", 23, unread=2, channel="direct"),
    person(4, "Carla", 38, channel="relay"),
    person(5, "davi", online=False),
]
RACING = [person(3, "BRUNO-PC", 23), person(6, "Elisa", 51), person(7, "FABIO-NOTE", online=False)]
NETWORKS = [
    network(1, "Friday LAN", FRIDAY, admin=True, can_delete=True, chat=True, unread=3),
    network(2, "Racing", RACING, chat=True),
    network(3, "Old server", [person(8, "Gil", online=False)], disabled=True),
]
SNAPSHOT = {
    "phase": {"state": "on"},
    "runtime": {"state": "ready", "detail": {"version": "1.1.3"}},
    "ip": "26.10.20.1",
    "alias": "my-desktop",
    "networks": NETWORKS,
    "seen": [],
    "notices": [],
    "firewall": {"state": "active", "detail": "nftables"},
    "port_mapping": {"state": "off"},
    "log": "",
}
SAID = [
    (2, "Ana", "is everybody in for tonight?"),
    (2, "Ana", "I open the server at nine"),
    (3, "BRUNO-PC", "I'm in, five minutes late"),
    (0, "", "same here. Which map?"),
    (4, "Carla", "the one from last week, we never finished it"),
]
CHAT = [
    {"id": i, "author": name, "mine": not who, "time": int(time.time()) - 60 * (12 - i), "text": text}
    for i, (who, name, text) in enumerate(SAID)
]
PUBLIC = [{"name": name, "members": n} for name, n in [("Retro shooters", 41), ("Co-op nights", 17), ("Strategy PT-BR", 88)]]


def answer(request):
    kind = request["method"]
    if kind == "hello":
        return "hello", {"version": VERSION}
    if kind == "snapshot":
        return "snapshot", SNAPSHOT
    if kind == "chat":
        return "chat", CHAT
    if kind == "send_chat":
        CHAT.append({"id": len(CHAT), "author": "", "mine": True, "time": int(time.time()), "text": request["params"]["text"]})
    if kind == "public_networks":
        return "public_networks", PUBLIC
    return "done", None


def main():
    folder = os.path.join(os.environ["XDG_RUNTIME_DIR"], "linmin-vpn")
    os.makedirs(folder, mode=0o700, exist_ok=True)
    path = os.path.join(folder, "supervisor.sock")
    if os.path.exists(path):
        os.unlink(path)
    server = socket.socket(socket.AF_UNIX)
    server.bind(path)
    server.listen()
    while True:
        client, _ = server.accept()
        with client, client.makefile("rwb") as stream:
            line = stream.readline()
            if not line:
                continue
            result, data = answer(json.loads(line))
            reply = {"v": 1, "result": result}
            if data is not None:
                reply["data"] = data
            stream.write(json.dumps(reply).encode() + b"\n")


if __name__ == "__main__":
    main()
