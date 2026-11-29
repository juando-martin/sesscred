# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Juan D. Martin
"""Kernel keyring backend, against the test process's private session
keyring (see conftest)."""

import errno
import time
import uuid

import linux_keyctl as K
import pytest

from sesscred.cache import make_entry
from sesscred.cache import keyring as kr
from sesscred.errors import SessionError


@pytest.fixture
def cache():
    c = kr.KeyringCache("test-" + uuid.uuid4().hex[:8])
    yield c
    serial = c._keyring(create=False)
    if serial:
        K.invalidate(serial)


def test_descriptions_round_trip():
    for domain, user in [("a@b", "u@x"), ("h[sudo]", ""), ("ñ/%", "jo sé")]:
        desc = kr.describe(domain, user)
        assert desc.count(b"@") == 1
        assert kr.parse_description(desc) == (domain, user)


def test_store_replace_lookup(cache):
    assert cache.get("d") is None and cache.entries() == []
    cache.put(make_entry("d", "a", "1", "prompt"))
    time.sleep(0.01)
    cache.put(make_entry("d", "b", "2", "keepassxc", "Entry"))
    cache.put(make_entry("d", "a", "3", "prompt"))
    assert cache.get("d", "a").password == "3"
    assert cache.get("d").user == "a"  # most recently stored
    infos = cache.entries()
    assert [(i.domain, i.user, i.source) for i in infos] == [
        ("d", "a", "prompt"),
        ("d", "b", "keepassxc"),
    ]
    assert cache.remove("d", "a") == 1 and cache.get("d", "a") is None
    assert cache.remove("d") == 1 and cache.entries() == []


def test_ttl_expires(cache):
    cache.put(make_entry("d", "a", "1", "prompt", ttl=1), ttl=1)
    assert cache.get("d", "a") is not None
    time.sleep(1.5)
    assert cache.get("d", "a") is None


def test_replacing_cancels_old_ttl(cache):
    cache.put(make_entry("d", "a", "1", "prompt", ttl=1), ttl=1)
    cache.put(make_entry("d", "a", "2", "prompt"))
    time.sleep(1.5)
    assert cache.get("d", "a").password == "2"


def test_permissions_and_location(cache):
    cache.put(make_entry("d", "a", "1", "prompt"))
    serial = cache._keyring(create=False)
    assert serial in list(K.list_keyring(K.KEY_SPEC_SESSION_KEYRING))
    assert K.key_info(serial).permissions == kr.PERM
    (member,) = list(K.list_keyring(serial))
    assert K.key_info(member).permissions == kr.PERM


def test_names_are_independent(cache):
    other = kr.KeyringCache(cache.name + "-other")
    cache.put(make_entry("d", "a", "1", "prompt"))
    assert other.get("d") is None
    assert other.lock_id() != cache.lock_id()
    serial = other._keyring(create=False)
    if hasattr(K, "get_keyring_id"):
        assert serial is None  # naming the lock creates nothing
    elif serial is not None:  # linux-keyctl 1.1: created by lock_id()
        K.invalidate(serial)


def test_clear(cache):
    for u in "abc":
        cache.put(make_entry("d", u, "x", "prompt"))
    assert cache.clear() == 3 and cache.entries() == []


def test_too_large(cache):
    from sesscred.errors import BackendError

    with pytest.raises(BackendError, match="too large"):
        cache.put(make_entry("d", "a", "x" * 40000, "prompt"))


def test_user_session_keyring_is_refused_old_keyctl(monkeypatch):
    fake = K.KeyInfo(b"keyring", 1000, 1000, 0, b"_uid_ses.1000")
    monkeypatch.delattr(kr.K, "get_keyring_id", raising=False)
    monkeypatch.setattr(kr.K, "key_info", lambda serial: fake)
    with pytest.raises(SessionError, match="sesscred run"):
        kr.check_session()


def test_user_session_keyring_is_refused(monkeypatch):
    monkeypatch.setattr(kr.K, "get_keyring_id", lambda spec: 42, raising=False)
    with pytest.raises(SessionError, match="sesscred run"):
        kr.check_session()


def test_user_namespace_session_keyring_is_refused(monkeypatch):
    # unshare -U: the namespace has its own user-session keyring, while
    # the process still has the inherited _uid_ses.UID one.
    fake = K.KeyInfo(b"keyring", 1000, 1000, 0, b"_uid_ses.1000")
    ids = {K.KEY_SPEC_SESSION_KEYRING: 1, K.KEY_SPEC_USER_SESSION_KEYRING: 2}
    monkeypatch.setattr(kr.K, "get_keyring_id", lambda spec: ids[spec],
                        raising=False)  # fmt: skip
    monkeypatch.setattr(kr.K, "key_info", lambda serial: fake)
    with pytest.raises(SessionError, match="sesscred run"):
        kr.check_session()


def test_own_session_keyring_is_accepted():
    kr.check_session()  # conftest joined a private session keyring


def test_failed_store_leaves_no_entry_without_expiry(cache, monkeypatch):
    from sesscred.errors import BackendError

    def fail(serial, timeout):
        raise OSError(errno.EDQUOT, "Disk quota exceeded")

    monkeypatch.setattr(kr.K, "set_timeout", fail)
    with pytest.raises(BackendError):
        cache.put(make_entry("d", "a", "1", "prompt", None, 60), 60)
    assert cache.get("d", "a") is None


def test_expired_payload_is_ignored(cache, monkeypatch):
    cache.put(make_entry("d", "a", "1", "prompt", None, 60), 60)
    real = kr.time.time
    monkeypatch.setattr(kr.time, "time", lambda: real() + 120)
    assert cache.get("d", "a") is None
