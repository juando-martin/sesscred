from sesscred.cache.memory import MemoryCache
from sesscred.refusals import contains, digest, remember


def test_refusal_digest_is_keyed_and_file_has_no_password(
    tmp_path, monkeypatch
):
    monkeypatch.setenv("XDG_RUNTIME_DIR", str(tmp_path))
    first, second = MemoryCache(), MemoryCache()
    assert digest(first, "password") != digest(second, "password")
    remember("host", "alice", digest(first, "password"), now=10)
    data = (tmp_path / "sesscred" / "refused.json").read_text()
    assert "password" not in data
    assert contains("host", "alice", digest(first, "password"), now=11)
    assert not contains("host", "alice", digest(second, "password"), now=11)


def test_malformed_refusals_are_empty(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_RUNTIME_DIR", str(tmp_path))
    path = tmp_path / "sesscred"
    path.mkdir(mode=0o700)
    file = path / "refused.json"
    file.write_text("{")
    file.chmod(0o600)
    assert not contains("host", "alice", "0" * 64)
