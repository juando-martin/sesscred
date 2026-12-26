# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Juan D. Martin
"""The shell examples of the manual do what it says, as written there."""

import base64
import os
import re
import shutil
import subprocess
import textwrap
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

DOCS = Path(__file__).resolve().parents[1] / "docs"


def example(page, word):
    """The only literal block of a page that contains ``word``."""
    blocks = re.findall(
        r"::\n\n((?:   .*\n|\n)+)", (DOCS / f"{page}.rst").read_text()
    )
    (found,) = [textwrap.dedent(b) for b in blocks if word in b]
    return found


@pytest.fixture
def server():
    """A server that wants alice's password, or answers ``server.fail``."""

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            wanted = base64.b64encode(rb'alice:r"ig\ht').decode()
            good = self.headers.get("Authorization") == f"Basic {wanted}"
            status = self.server.fail or (200 if good else 401)
            self.server.answers.append(status)
            self.send_response(status)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"{}")

        def log_message(self, *args):
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    server.fail, server.answers = None, []
    thread = threading.Thread(target=server.serve_forever)
    thread.start()
    yield server
    server.shutdown()
    server.server_close()
    thread.join()


@pytest.fixture
def run_curl_example(tmp_path):
    """Run it with a false sesscred: the first password is ``first``, and
    each --retry gives the next of ``typed``, then none."""
    if not shutil.which("curl"):
        pytest.skip("curl is not installed")

    def run(url, first, *typed):
        bin_dir = tmp_path / "bin"
        bin_dir.mkdir()
        for n, password in enumerate((first, *typed)):
            (tmp_path / f"password{n}").write_text(f"alice\n{password}\n")
        tool = bin_dir / "sesscred"
        tool.write_text(textwrap.dedent("""\
            #!/bin/sh
            echo "$*" >> calls
            cat "password$(($(wc -l < calls) - 1))" 2>/dev/null
            """))
        tool.chmod(0o700)
        script = example("integration", "--retry")
        assert script.count("https://example.com/api") == 1
        script = script.replace("https://example.com/api", url)
        env = {"PATH": f"{bin_dir}:{os.environ['PATH']}",
               "HOME": str(tmp_path)}  # fmt: skip
        done = subprocess.run(["sh", "-c", script], cwd=tmp_path, env=env,
                              capture_output=True, timeout=30)  # fmt: skip
        calls = (tmp_path / "calls").read_text().splitlines()
        return done.returncode, calls

    return run


GET, RETRY = "get example.com", "get --retry example.com"


def url(server):
    return f"http://127.0.0.1:{server.server_port}/api"


def test_curl_with_the_right_password(server, run_curl_example, tmp_path):
    assert run_curl_example(url(server), r'r"ig\ht') == (0, [GET])
    assert (tmp_path / "answer.json").read_text() == "{}"


def test_curl_with_wrong_passwords(server, run_curl_example):
    result = run_curl_example(url(server), "old", "typo", r'r"ig\ht')
    assert result == (0, [GET, RETRY, RETRY])
    assert server.answers == [401, 401, 200]


def test_curl_when_the_user_gives_up(server, run_curl_example):
    assert run_curl_example(url(server), "old") == (1, [GET, RETRY])


@pytest.mark.parametrize("status", [403, 500, 503])
def test_curl_with_another_error(status, server, run_curl_example):
    """It says nothing about the password: no --retry."""
    server.fail = status
    assert run_curl_example(url(server), "good") == (3, [GET])


def test_curl_without_a_connection(server, run_curl_example):
    where = url(server)
    server.server_close()
    assert run_curl_example(where, "good") == (3, [GET])


def test_the_example_files_do_not_replace_yours(tmp_path):
    config = tmp_path / ".config" / "sesscred"
    config.mkdir(parents=True)
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    tool = bin_dir / "sesscred"
    tool.write_text("#!/bin/sh\necho from the example\n")
    tool.chmod(0o700)
    env = {"PATH": f"{bin_dir}:{os.environ['PATH']}", "HOME": str(tmp_path)}
    for file, word in (
        ("config.toml", "config example"),
        ("rules.toml", "rule example"),
    ):
        script = example("getting-started", word)
        for before in (None, "mine\n"):
            if before:
                (config / file).write_text(before)
            subprocess.run(["sh", "-c", script], env=env, capture_output=True)
            expected = before or "from the example\n"
            assert (config / file).read_text() == expected
            assert (config / file).stat().st_mode & 0o777 == 0o600
