#!/usr/bin/env python3
"""A stand-in for linmin-supervisor with made-up people, for screenshots.

It never touches the network. Run it with its own runtime
directory, so that the real supervisor is left alone:

    XDG_RUNTIME_DIR=/tmp/demo tools/demo_supervisor.py
"""

import json
import os
import socket
import sys
import time

VERSION = sys.argv[1] if len(sys.argv) > 1 else "0.0.0"
LANG = os.environ.get("DEMO_LANG", "en").lower()


def person(number, alias, ms=None, online=True, **more):
    ip = f"26.10.20.{number}"
    return {"id": number, "alias": alias, "ip": ip, "online": online, "rtt_ms": ms, "applicant": False, **more}


def network(number, name, nodes, **more):
    flags = {"allow_without_password": False, "block_new_members": False, "props_known": True}
    rights = {"can_delete": False, "last_admin": False}
    return {"id": f"{number:032x}", "name": name, **flags, **rights, "nodes": nodes, **more}


SCENES = {
    "en": {
        "alias": "my-desktop",
        "names": ("Ana", "BRUNO-PC", "Carla", "davi", "Elisa", "FABIO-NOTE", "Gil"),
        "nets": ("Friday LAN", "Racing", "Old server"),
        "said": [
            (2, 0, "is everybody in for tonight?"),
            (2, 0, "I open the server at nine"),
            (3, 1, "I'm in, five minutes late"),
            (0, None, "same here. Which map?"),
            (4, 2, "the one from last week, we never finished it"),
        ],
    },
    "pt": {
        "alias": "meu-pc",
        "names": ("Ana", "BRUNO-PC", "Carla", "davi", "Elisa", "FABIO-NOTE", "Gil"),
        "nets": ("LAN de sexta", "Corrida", "Servidor antigo"),
        "said": [
            (2, 0, "todo mundo topa hoje à noite?"),
            (2, 0, "abro o servidor às nove"),
            (3, 1, "eu vou, chego cinco minutos atrasado"),
            (0, None, "também vou. Qual mapa?"),
            (4, 2, "aquele da semana passada, a gente nem terminou"),
        ],
    },
    "ru": {
        "alias": "мой-пк",
        "names": ("Анна", "DMITRY-PC", "Катя", "иван", "Ольга", "SERGEY-NOTE", "Макс"),
        "nets": ("Пятничная LAN", "Гонки", "Старый сервер"),
        "said": [
            (2, 0, "все готовы сегодня вечером?"),
            (2, 0, "открою сервер в девять"),
            (3, 1, "я в деле, опоздаю на пять минут"),
            (0, None, "я тоже. Какая карта?"),
            (4, 2, "та с прошлой недели, мы её так и не доиграли"),
        ],
    },
}

SCENE = SCENES.get(LANG, SCENES["en"])
NAMES = SCENE["names"]
NETS = SCENE["nets"]

FRIDAY = [
    person(2, NAMES[0], 14, admin=True),
    person(3, NAMES[1], 23, unread=2, channel="direct"),
    person(4, NAMES[2], 38, channel="relay"),
    person(5, NAMES[3], online=False),
]
RACING = [person(3, NAMES[1], 23), person(6, NAMES[4], 51), person(7, NAMES[5], online=False)]
NETWORKS = [
    network(1, NETS[0], FRIDAY, admin=True, can_delete=True, chat=True, unread=3),
    network(2, NETS[1], RACING, chat=True),
    network(3, NETS[2], [person(8, NAMES[6], online=False)], disabled=True),
]
SNAPSHOT = {
    "phase": {"state": "on"},
    "ip": "26.10.20.1",
    "alias": SCENE["alias"],
    "networks": NETWORKS,
    "seen": [],
    "firewall": {"state": "active", "detail": "nftables"},
    "log": "",
}
CHAT = [
    {"id": i, "author": "" if idx is None else NAMES[idx], "mine": not who, "time": int(time.time()) - 60 * (12 - i), "text": text}
    for i, (who, idx, text) in enumerate(SCENE["said"])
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
