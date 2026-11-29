# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Juan D. Martin
"""A fake KeePassXC browser-integration server, for protocol tests."""

import base64
import json
import os
import socket
import threading
import time

from nacl.public import Box, PrivateKey, PublicKey

from sesscred.sources.kpxc import increment


def b64(data):
    return base64.b64encode(data).decode()


def unb64(text):
    return base64.b64decode(text)


class FakeKeePassXC:
    def __init__(self, path):
        self.path = str(path)
        self.locked = False
        self.approve = True
        self.assoc = {}  # id -> key
        self.entries = {}  # url -> [entry]
        self.chunk = None  # send replies in pieces of this size
        self.signal_first = False  # send a signal before each reply
        self.bad_nonce = False
        self.unlock_delay = 0.2
        self.log = []
        self._sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self._sock.bind(self.path)
        self._sock.listen(8)
        self._stop = False
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def close(self):
        self._stop = True
        self._sock.close()
        try:
            os.unlink(self.path)
        except OSError:
            pass

    def _serve(self):
        while not self._stop:
            try:
                conn, _ = self._sock.accept()
            except OSError:
                return
            threading.Thread(
                target=self._handle, args=(conn,), daemon=True
            ).start()

    def _send(self, conn, obj):
        data = json.dumps(obj, separators=(",", ":")).encode()
        if self.chunk:
            for i in range(0, len(data), self.chunk):
                conn.sendall(data[i : i + self.chunk])
                time.sleep(0.001)
        else:
            conn.sendall(data)

    def _handle(self, conn):
        state = {"box": None, "associated": False}
        buf = ""
        decoder = json.JSONDecoder()
        with conn:
            while True:
                try:
                    data = conn.recv(65536)
                except OSError:
                    return
                if not data:
                    return
                buf += data.decode()
                while buf.strip():
                    try:
                        msg, end = decoder.raw_decode(buf.lstrip())
                    except json.JSONDecodeError:
                        break
                    buf = buf.lstrip()[end:]
                    self._process(conn, state, msg)

    def _error(self, conn, action, code):
        self._send(conn, {"action": action, "errorCode": str(code),
                          "error": f"error {code}"})  # fmt: skip

    def _process(self, conn, state, msg):
        action = msg.get("action")
        self.log.append(action)
        if self.signal_first:
            self._send(conn, {"action": "database-locked"})
        if action == "change-public-keys":
            sk = PrivateKey.generate()
            state["box"] = Box(sk, PublicKey(unb64(msg["publicKey"])))
            state["client_key"] = msg["publicKey"]
            self._send(conn, {
                "action": action, "version": "2.7.10",
                "publicKey": b64(bytes(sk.public_key)),
                "nonce": b64(increment(unb64(msg["nonce"]))),
                "success": "true",
            })  # fmt: skip
            return
        if self.locked:
            if msg.get("triggerUnlock") == "true":

                def unlock():
                    time.sleep(self.unlock_delay)
                    self.locked = False
                    self._send(conn, {"action": "database-unlocked"})

                threading.Thread(target=unlock, daemon=True).start()
            self._error(conn, action, 1)
            return
        nonce = unb64(msg["nonce"])
        inner = json.loads(state["box"].decrypt(unb64(msg["message"]), nonce))
        reply = None
        if action == "get-databasehash":
            reply = {"hash": "dbhash"}
        elif action == "associate":
            if inner.get("key") != state["client_key"] or not self.approve:
                return self._error(conn, action, 6)
            ident = f"sesscred-{len(self.assoc) + 1}"
            self.assoc[ident] = inner["idKey"]
            state["associated"] = True
            reply = {"id": ident, "hash": "dbhash"}
        elif action == "test-associate":
            if self.assoc.get(inner.get("id")) != inner.get("key"):
                return self._error(conn, action, 8)
            state["associated"] = True
            reply = {"id": inner["id"], "hash": "dbhash"}
        elif action == "get-logins":
            if not state["associated"]:
                return self._error(conn, action, 8)
            found = self.entries.get(inner.get("url"))
            if not found:
                return self._error(conn, action, 15)
            reply = {"count": len(found), "entries": found, "hash": "dbhash"}
        else:
            return self._error(conn, action, 12)
        out_nonce = increment(nonce)
        if self.bad_nonce:
            out_nonce = increment(out_nonce)
        body = dict(reply, action=action, success="true",
                    nonce=b64(out_nonce))  # fmt: skip
        encrypted = state["box"].encrypt(json.dumps(body).encode(), out_nonce)
        self._send(conn, {"action": action,
                          "message": b64(encrypted.ciphertext),
                          "nonce": b64(out_nonce)})  # fmt: skip
