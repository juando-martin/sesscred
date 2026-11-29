# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Juan D. Martin
import pytest

from sesscred.errors import UsageError
from sesscred.values import (
    Pattern,
    check_domain,
    check_user,
    display,
    format_duration,
    parse_duration,
)


def test_domain_is_stripped_and_kept_exact():
    assert check_domain("  Host[sudo] ") == "Host[sudo]"
    assert check_domain(b"example.com") == "example.com"


@pytest.mark.parametrize(
    "bad", ["", "   ", "a\nb", "a\x00b", "x" * 256, b"\xff"]
)
def test_bad_domains(bad):
    with pytest.raises(UsageError):
        check_domain(bad)


def test_user_may_be_empty_or_none():
    assert check_user("") == ""
    assert check_user(None) is None
    with pytest.raises(UsageError):
        check_user("a\tb")


def test_pattern_has_only_star():
    p = Pattern("myhost[sudo]")
    assert p.match("myhost[sudo]")
    assert not p.match("myhosts")
    assert Pattern("*.example.com").match("a.b.example.com")
    assert not Pattern("*.example.com").match("example.com")
    assert Pattern("a?b").match("a?b") and not Pattern("a?b").match("axb")


def test_path_patterns():
    assert Pattern("sudo").match_path("/usr/bin/sudo")
    assert Pattern("sudo").match_path("sudo", verified=False)
    assert Pattern("/usr/bin/*").match_path("/usr/bin/curl")
    assert not Pattern("/usr/bin/sudo").match_path("sudo", verified=False)
    assert not Pattern("/usr/bin/sudo").match_path("/usr/bin/sudo", False)


@pytest.mark.parametrize(
    "value,seconds",
    [(90, 90), ("90s", 90), ("30m", 1800), ("8h", 28800), ("2d", 172800)],
)
def test_durations(value, seconds):
    assert parse_duration(value) == seconds


@pytest.mark.parametrize("bad", [0, -1, "8 hours", "h", True, 1.5])
def test_bad_durations(bad):
    with pytest.raises(ValueError):
        parse_duration(bad)


def test_format_duration():
    assert format_duration(28800) == "8h"
    assert format_duration(90) == "90s"


def test_display_sanitises():
    assert display("a\x1b[31mb") == "a?[31mb"
    assert display("x‮y") == "x?y"
    assert display("abc", limit=2) == "a…"


def test_display_hides_line_breaks_and_surrogates():
    # U+2028/U+2029 break lines in Pango and Qt; a lone surrogate (an
    # undecodable byte from /proc) makes zenity refuse its --text.
    assert display("a b c") == "a?b?c"
    assert display("caf\udce9") == "caf?"


@pytest.mark.parametrize("bad", ["nas Requested by: x", "caf\udce9"])
def test_line_breaks_and_undecodable_text_rejected(bad):
    with pytest.raises(UsageError):
        check_domain(bad)
    with pytest.raises(UsageError):
        check_user(bad)


def test_request_message_keeps_its_lines():
    from sesscred.prompt import MESSAGE_LINES, Request

    question = (
        "The authenticity of host 'h' can't be established.\n"
        + "x" * 290 + "\n"
        + "Are you sure you want to continue connecting (yes/no)? "
    )  # fmt: skip
    lines = Request("t", question, details=("d\x1b",)).lines()
    assert lines[-2].startswith("Are you sure") and lines[-1] == "d?"
    many = Request("t", "\n".join(["l"] * 30)).lines()
    assert len(many) == MESSAGE_LINES + 1 and many[-1] == "…"
