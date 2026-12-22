# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Juan D. Martin
"""A git smart-HTTP server with Basic authentication, for tests.

Serves ``http://127.0.0.1:PORT/test.git``, a one-commit repository,
through ``git http-backend``; any request without the right user and
password gets 401. Runs in a thread of the test process.
"""

import base64
import http.server
import os
import subprocess
import threading


class GitServer:
    """Start with :meth:`start`, stop with :meth:`close`.

    Attributes:
        url: The repository URL (no user in it).
        log: ``(status, method, path)`` of every request.
    """

    def __init__(self, root, user, password):
        self.root = root
        self.user = user
        self.password = password
        self.log = []
        repo, work = root / "test.git", root / "work"
        ident = dict(os.environ, GIT_AUTHOR_NAME="test",
                     GIT_COMMITTER_NAME="test",
                     GIT_AUTHOR_EMAIL="test@example.com",
                     GIT_COMMITTER_EMAIL="test@example.com",
                     GIT_CONFIG_GLOBAL=os.devnull,
                     GIT_CONFIG_NOSYSTEM="1")  # fmt: skip
        for cmd in (
            ["git", "init", "-q", "--bare", "-b", "main", str(repo)],
            ["git", "init", "-q", "-b", "main", str(work)],
        ):
            subprocess.run(cmd, check=True, env=ident)
        (work / "README").write_text("credential helper test\n")
        for cmd in (
            ["git", "-C", str(work), "add", "README"],
            ["git", "-C", str(work), "commit", "-qm", "test"],
            ["git", "-C", str(work), "push", "-q", str(repo), "main"],
        ):
            subprocess.run(cmd, check=True, env=ident)
        self._httpd = http.server.ThreadingHTTPServer(
            ("127.0.0.1", 0), self._handler()
        )
        host, port = self._httpd.server_address
        self.url = f"http://{host}:{port}/test.git"
        self.domain = f"{host}:{port}[http]"

    def start(self):
        threading.Thread(target=self._httpd.serve_forever, daemon=True).start()
        return self

    def close(self):
        self._httpd.shutdown()
        self._httpd.server_close()

    def _handler(self):
        server = self
        expected = (
            "Basic "
            + base64.b64encode(
                f"{self.user}:{self.password}".encode()
            ).decode()
        )

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def handle_git(self):
                if self.headers.get("Authorization") != expected:
                    self.send_response(401)
                    self.send_header("WWW-Authenticate", 'Basic realm="test"')
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    server.log.append((401, self.command, self.path))
                    return
                path, _, query = self.path.partition("?")
                length = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(length) if length else b""
                env = {
                    "PATH": os.environ["PATH"],
                    "GIT_PROJECT_ROOT": str(server.root),
                    "GIT_HTTP_EXPORT_ALL": "1",
                    "PATH_INFO": path,
                    "QUERY_STRING": query,
                    "REQUEST_METHOD": self.command,
                    "CONTENT_TYPE": self.headers.get("Content-Type", ""),
                    "CONTENT_LENGTH": str(length),
                    "REMOTE_USER": server.user,
                    "REMOTE_ADDR": "127.0.0.1",
                    "GIT_CONFIG_NOSYSTEM": "1",
                    "GIT_CONFIG_GLOBAL": os.devnull,
                }
                for header, var in (
                    ("Content-Encoding", "HTTP_CONTENT_ENCODING"),
                    ("Git-Protocol", "GIT_PROTOCOL"),
                ):
                    if self.headers.get(header):
                        env[var] = self.headers[header]  # fmt: skip
                out = subprocess.run(
                    ["git", "http-backend"],
                    input=body,
                    env=env,
                    capture_output=True,
                ).stdout
                sep = b"\r\n\r\n" if b"\r\n\r\n" in out else b"\n\n"
                head, _, payload = out.partition(sep)
                status, headers = 200, []
                for line in head.decode("latin-1").splitlines():
                    key, _, value = line.partition(":")
                    if key.lower() == "status":
                        status = int(value.split()[0])
                    elif key:
                        headers.append((key, value.strip()))
                self.send_response(status)
                for key, value in headers:
                    self.send_header(key, value)
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)
                server.log.append((status, self.command, self.path))

            do_GET = do_POST = handle_git

            def log_message(self, *args):
                pass

        return Handler
