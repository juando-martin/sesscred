"""Where requests are recorded (keep_requests) and which
(remember_requests)."""

import time

import pytest

from helpers import allowing, requester, step

from sesscred import recent

NAS = requester(step("/home/alice/bin/nas.sh", "--mount"))


@pytest.fixture(autouse=True)
def session_records(tmpfs):
    """Records of the session need a runtime directory in memory."""


def test_disk_records_are_kept_apart(isolated_env):
    recent.record("nas", "alice", NAS, "allowed", keep="disk")
    disk = isolated_env / "state" / "sesscred" / recent.FILE
    assert disk.exists() and oct(disk.stat().st_mode & 0o777) == "0o600"
    assert [s.domain for s in recent.load(keep="disk")] == ["nas"]
    assert recent.load() == []  # not in the session's
    recent.record("web", None, NAS, "allowed")
    assert [s.domain for s in recent.load()] == ["web"]


def test_disk_limits(isolated_env, monkeypatch):
    now = time.time()
    for i in range(recent.DISK_RECORDS + 5):
        recent.record(f"d{i}", None, NAS, "allowed", keep="disk")
    seen = recent.load(keep="disk")
    assert len(seen) == recent.DISK_RECORDS and seen[0].domain == "d204"
    # A day is nothing on disk; past 30 days, saved or not, they go.
    later = now + 2 * 24 * 3600
    assert len(recent.load(later, keep="disk")) == recent.DISK_RECORDS
    recent.save("kept", None, NAS, keep="disk")
    gone = now + recent.DISK_AGE + 60
    assert recent.load(gone, keep="disk") == []


def test_back_to_the_session_erases_the_disk(isolated_env):
    recent.record("nas", "alice", NAS, "allowed", keep="disk")
    recent.purge(mode="asked", keep="disk")
    assert recent.load(keep="disk")
    recent.purge(mode="asked", keep="session")
    assert not (isolated_env / "state" / "sesscred" / recent.FILE).exists()


def test_clear_erases_both(isolated_env):
    recent.record("nas", "alice", NAS, "allowed", keep="disk")
    recent.record("web", None, NAS, "allowed")
    assert recent.clear() is True
    assert recent.load() == [] and recent.load(keep="disk") == []
    assert recent.clear() is False


def test_none_erases_both(isolated_env):
    recent.record("nas", "alice", NAS, "allowed", keep="disk")
    recent.record("web", None, NAS, "allowed")
    recent.purge(mode="none", keep="disk")
    assert recent.load() == [] and recent.load(keep="disk") == []


def test_the_settings():
    cfg = allowing("")
    assert (cfg.remember_requests, cfg.keep_requests) == ("asked", "session")
    cfg = allowing(
        '[prompt]\nremember_requests = "all"\nkeep_requests = "disk"\n'
    )
    assert (cfg.remember_requests, cfg.keep_requests) == ("all", "disk")
    assert (
        allowing("[prompt]\nremember_requests = true\n").remember_requests
        == "asked"
    )


def _engine(text, rules, *choices):
    from sesscred.cache.memory import MemoryCache
    from sesscred.engine import Engine
    from sesscred.prompt import NO, Prompter

    class User(Prompter):
        name = "user"

        @classmethod
        def usable(cls):
            return True

        def ask_credentials(self, req):
            return None

        def confirm(self, req):
            return False

        def choose(self, req, extra=None, more=None):
            return choices[0] if choices else NO

        def ask_text(self, req, secret=True):
            return None

    from sesscred.cache import make_entry

    cache = MemoryCache()  # cached: no typing dialog after the question
    cache.put(make_entry("nas", "alice", "pw", "prompt"))
    return Engine(allowing(text, rules), cache=cache, prompter=User(),
                  requester=NAS)  # fmt: skip


DENY = 'otherwise = "deny"\n'
ASK = 'otherwise = "ask"\n'


def test_which_requests_are_recorded():
    from sesscred.prompt import YES

    # "asked", the default: a confirmation is, a deny without one is not.
    _engine("", DENY).get("nas", "alice")
    assert recent.load() == []
    _engine("", ASK, YES).get("nas", "alice")
    assert [s.answer for s in recent.load()] == ["allowed"]
    recent.clear()
    # "all": also what was decided without asking.
    _engine('[prompt]\nremember_requests = "all"\n', DENY).get("nas", "bob")
    assert [s.answer for s in recent.load()] == ["denied, not asked"]
    recent.clear()
    # "saved": neither.
    text = '[prompt]\nremember_requests = "saved"\n'
    _engine(text, ASK, YES).get("nas", "alice")
    assert recent.load() == []
    # On disk.
    text = '[prompt]\nkeep_requests = "disk"\n'
    _engine(text, ASK, YES).get("nas", "alice")
    assert recent.load() == [] and len(recent.load(keep="disk")) == 1


def test_an_old_record_past_the_desktop_is_cut_there():
    """Recorded before Cinnamon was known as the desktop: the chain goes
    on past its shell, and the outermost program would be the desktop."""
    item = {
        "time": time.time(), "domain": "tdy", "user": "alice",
        "words": "the script ~/bin/mkey", "answer": "allowed",
        "origin": "unknown", "tool": None, "processes": [
            {"path": "/home/alice/bin/mkey", "args": "", "verified": True,
             "script": True, "arg_list": []},
            {"path": "/usr/bin/cinnamon", "args": "--replace",
             "verified": True, "script": False, "arg_list": ["--replace"]},
            {"path": "cinnamon-launcher", "args": "", "verified": True,
             "script": False, "arg_list": []},
        ],
    }  # fmt: skip
    f = recent._decode(item).facts()
    assert [s.name for s in f.steps] == ["/home/alice/bin/mkey"]
    assert f.origin == "desktop"
    from sesscred.always import narrowest

    rule, new = narrowest(f, "tdy", "alice", {})
    assert new == ("mkey", {"path": "/home/alice/bin/mkey"})
    assert rule["program"] == "mkey" and rule["from"] == "desktop"
