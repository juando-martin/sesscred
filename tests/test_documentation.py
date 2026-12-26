# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Juan D. Martin
"""Offline reference generation and documentation-tool safety tests."""

import contextlib
import importlib.util
import io
import socket
import subprocess
from pathlib import Path
from unittest.mock import Mock, patch

import pytest

from tools import docs

ROOT = Path(__file__).resolve().parents[1]


def test_build_uses_strict_fresh_sphinx_invocation():
    output = ROOT / "docs" / "_build" / "test-html"
    with patch("tools.docs.subprocess.run") as run:
        docs.build(output)
    argv = run.call_args.args[0]
    for flag in ("-E", "-a", "-n", "-W", "--keep-going"):
        assert flag in argv
    assert argv[-2:] == [str(ROOT / "docs"), str(output)]
    assert run.call_args.kwargs["check"] is True


def test_preview_binds_only_loopback_and_closes_on_interrupt():
    server = Mock(server_port=8123)
    server.serve_forever.side_effect = KeyboardInterrupt
    manager = Mock()
    manager.__enter__ = Mock(return_value=server)
    manager.__exit__ = Mock(return_value=False)
    with (
        patch("tools.docs.build") as build,
        patch(
            "tools.docs.ThreadingHTTPServer", return_value=manager
        ) as factory,
        contextlib.redirect_stdout(io.StringIO()),
    ):
        assert docs.main(["serve", "--port", "8123"]) == 0
    build.assert_called_once()
    assert factory.call_args.args[0] == ("127.0.0.1", 8123)
    manager.__exit__.assert_called_once()


def test_build_resolves_relative_output_before_changing_working_dir(
    tmp_path, monkeypatch
):
    monkeypatch.chdir(tmp_path)
    with patch("tools.docs.subprocess.run") as run:
        docs.build(Path("html"))
    assert run.call_args.args[0][-1] == str(tmp_path / "html")
    assert run.call_args.kwargs["cwd"] == ROOT


def test_failed_build_is_not_served_or_reported_as_success():
    with (
        patch(
            "tools.docs.build",
            side_effect=subprocess.CalledProcessError(1, ["sphinx"]),
        ),
        patch("tools.docs.ThreadingHTTPServer") as serve,
        contextlib.redirect_stderr(io.StringIO()) as errors,
    ):
        assert docs.main(["serve"]) == 1
    serve.assert_not_called()
    assert "ERROR:" in errors.getvalue()


def test_invalid_port_is_a_usage_error():
    with (
        patch("tools.docs.build") as build,
        contextlib.redirect_stderr(io.StringIO()),
        pytest.raises(SystemExit) as exit_,
    ):
        docs.main(["serve", "--port", "70000"])
    assert exit_.value.code == 2
    build.assert_not_called()


# Everything a documentation build must never do: read the user's
# configuration, touch a keyring or a private directory, read /proc,
# show a dialog, contact KeePassXC, run a program or open a connection.
# The documented objects themselves stay intact (autodoc must see
# them); the primitives they would use are replaced inside sesscred's
# modules by proxies that can be inspected but never called.
GUARDED = (
    ("sesscred.config", "os"),
    ("sesscred.config", "tomllib"),
    ("sesscred.cache.keyring", "K"),
    ("sesscred.runtime", "os"),
    ("sesscred.runtime", "fcntl"),
    ("sesscred.process", "os"),
    ("sesscred.prompt", "os"),
    ("sesscred.prompt.tty", "os"),
    ("sesscred.prompt.gui", "subprocess"),
    ("sesscred.stores.kpxc", "socket"),
    ("sesscred.completion", "os"),
)
KEYCTL = (
    "add_key", "join_session_keyring", "key_info", "list_keyring",
    "read_key", "search", "new_keyring",
)  # fmt: skip


class Forbidden:
    """Stands for a module; any call through it fails the test."""

    def __init__(self, name):
        self._name = name

    def __getattr__(self, attr):
        if attr.startswith("__"):
            raise AttributeError(attr)
        return Forbidden(f"{self._name}.{attr}")

    def __call__(self, *args, **kwargs):
        raise AssertionError(f"documentation build called {self._name}")


@pytest.mark.skipif(
    not importlib.util.find_spec("sphinx"),
    reason="optional docs extra not installed",
)
def test_html_build_is_offline_and_side_effect_free(tmp_path):
    from sphinx.application import Sphinx

    forbidden = AssertionError("documentation must be side-effect free")
    warnings = io.StringIO()
    with contextlib.ExitStack() as stack:
        for module, name in GUARDED:
            stack.enter_context(
                patch(f"{module}.{name}", Forbidden(f"{module}.{name}"))
            )
        for name in KEYCTL:
            stack.enter_context(
                patch(f"linux_keyctl.{name}", side_effect=forbidden)
            )
        stack.enter_context(patch("subprocess.Popen", side_effect=forbidden))
        stack.enter_context(
            patch.object(socket.socket, "connect", side_effect=forbidden)
        )
        app = Sphinx(
            srcdir=str(ROOT / "docs"),
            confdir=str(ROOT / "docs"),
            outdir=str(tmp_path / "html"),
            doctreedir=str(tmp_path / "doctrees"),
            buildername="html",
            status=io.StringIO(),
            warning=warnings,
            freshenv=True,
            warningiserror=True,
            confoverrides={"nitpicky": True},
        )
        app.build(force_all=True)
    assert app.statuscode == 0, warnings.getvalue()
    assert warnings.getvalue() == ""
    html = tmp_path / "html"
    cli = (html / "cli.html").read_text()
    assert "--no-input" in cli and "completion install" in cli
    api = (html / "api.html").read_text()
    assert "get_credentials" in api and "Provisional" in api
    assert "_static/layout.css" in api
    assert (html / "_static" / "layout.css").read_bytes() == (
        ROOT / "docs" / "_static" / "layout.css"
    ).read_bytes()
    config = (html / "configuration.html").read_text()
    upgrading = (html / "upgrading.html").read_text()
    for page, keys in (
        (config, ("timeout", "unlock", "allow_session")),
        (upgrading, ("confirm", "trusted", "blocked")),
    ):
        for key in keys:
            assert f'<span class="pre">{key}</span>' in page
    modules = (html / "modules.html").read_text()
    assert "sesscred.values" in modules
    assert 'id="module-sesscred.values"' in modules
    # Documented in internals.rst, so not again here:
    assert 'id="module-sesscred.engine"' not in modules
