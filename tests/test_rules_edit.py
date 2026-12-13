"""The Rules, Requests and Programs pages' model."""

import dataclasses
import tomllib

import pytest
from helpers import requester, step

from sesscred import recent
from sesscred.editor.files import Changed, Refused
from sesscred.editor.model import Model
from sesscred.editor.rules_edit import Form, RulesEditor, form_of, table_of

TEXT = """\
# Mine.
otherwise = "ask"

[program.nas]  # the NAS script
label = "NAS mount"
path = "/home/alice/bin/nas.sh"

# Ask for it from anywhere else.
[[rule]]
program = "nas"
tool = "sudo"
command = "mount *"
action = "allow"

# Deny the rest of sudo.
[[rule]]
tool = "sudo"
domain = "myhost[sudo]"
action = "deny"
"""
NAS = requester(step("/home/alice/bin/nas.sh"), tool="sudo",
                command=("mount", "/mnt"))  # fmt: skip


@pytest.fixture
def editor(write_config, monkeypatch):
    path = write_config("", rules=TEXT)
    monkeypatch.setenv("SESSCRED_CONFIG", str(path))
    return RulesEditor(Model())


def test_rows_read_as_sentences(editor):
    rows = editor.rows()
    assert [r.kind for r in rows] == ["rule", "rule", "otherwise"]
    first = rows[0]
    assert (first.who, first.how, first.what, first.action) == (
        "NAS mount",
        "sudo mount *",
        "any password",
        "allow",
    )
    assert rows[1].what == "myhost[sudo]" and rows[2].action == "ask"


def test_the_form_round_trips(editor):
    table = editor.table(0)
    form = form_of(table)
    assert (form.program, form.tool, form.command) == (
        "nas",
        "sudo",
        "mount *",
    )
    assert table_of(form, table) == table
    form = Form(
        program="nas",
        args='["-a", "..."]',
        origins=("cron",),
        domain='["a", "b"]',
        user='{ exact = "x*" }',
        action="deny",
    )
    assert table_of(form) == {
        "program": "nas",
        "args": ["-a", "..."],
        "from": "cron",
        "domain": ["a", "b"],
        "user": {"exact": "x*"},
        "action": "deny",
    }
    with pytest.raises(Refused, match="Arguments"):
        table_of(Form(args="[1,"))


def test_changes_keep_comments_and_are_described(editor):
    table = editor.table(1)
    table["action"] = "ask"
    editor.update(1, table)
    editor.move(1, 0)
    editor.duplicate(0)
    editor.set_otherwise("deny")
    text = editor.file.text
    assert "# Mine." in text and "# the NAS script" in text
    assert text.index("# Deny the rest of sudo.") < text.index(
        "# Ask for it from anywhere else."
    )
    assert [r.where for r in editor.rows()][:3] == [
        "rule 1",
        "rule 2",
        "rule 3",
    ]
    lines, gives = editor.changes()
    assert lines[0] == "Anything else: ask → deny"
    assert any("added" in line for line in lines) and not gives
    editor.revert()
    assert not editor.dirty() and editor.changes() == ([], False)


def test_invalid_changes_are_refused_and_undone(editor):
    table = editor.table(0)
    table["program"] = "missing"
    with pytest.raises(Refused):
        editor.update(0, table)
    assert editor.table(0)["program"] == "nas" and not editor.dirty()
    with pytest.raises(Refused, match="name nas"):
        editor.remove_program("nas")


def test_programs(editor):
    editor.set_program("web", {"path": "/usr/bin/web", "label": "Web"})
    assert [p[0] for p in editor.programs()] == ["nas", "web"]
    editor.set_program("web", {"path": "/usr/bin/web2"})
    assert [p[2] for p in editor.programs()] == [1, 0]  # rules naming it
    assert editor.data["program"]["web"] == {"path": "/usr/bin/web2"}
    editor.remove_program("web")
    assert "web" not in editor.data["program"]


def test_save_and_a_change_meanwhile(editor):
    editor.set_otherwise("deny")
    editor.save()
    assert 'otherwise = "deny"' in editor.path.read_text()
    assert "# Mine." in editor.path.read_text() and not editor.dirty()
    editor.set_otherwise("allow")
    editor.path.write_text(editor.path.read_text() + "\n")
    with pytest.raises(Changed):
        editor.save()
    editor.revert()  # reads it again: saving works anew
    editor.set_otherwise("allow")
    editor.save()
    assert 'otherwise = "allow"' in editor.path.read_text()


def test_requests_and_rules_made_from_them(editor, tmpfs):
    recent.record("myhost[sudo]", "alice", requester(
        step("/home/alice/bin/backup.sh"), tool="sudo", command=("ls",)),
        "refused")  # fmt: skip
    editor.model.reload()
    seen = editor.model.seen[0]
    assert editor.ruling(seen).rule.index == 2  # the deny
    index = editor.add_rule_for(seen, "allow")
    assert index == 1  # above the deny
    data = tomllib.loads(editor.file.text)
    assert data["program"]["backup.sh"] == {
        "path": "/home/alice/bin/backup.sh"
    }
    assert editor.ruling(seen).decision.value == "allow"
    lines, gives = editor.changes()
    assert gives and any(
        "given without asking (was: refused)" in line for line in lines
    )


def test_no_arguments_stays_no_arguments(editor):
    """``args = ""`` (no arguments at all) is shown as ``[]``, not as an
    empty field, which would mean any arguments."""
    table = {"program": "nas", "args": "", "action": "allow"}
    form = form_of(table)
    assert form.args == "[]"
    again = table_of(dataclasses.replace(form, note="checked"), table)
    assert again["args"] == [] and again["note"] == "checked"
    assert form_of({"program": "nas", "action": "allow"}).args == ""


def test_a_locked_rules_file_is_said(editor, monkeypatch):
    from sesscred import rulefiles
    from sesscred.runtime import LockTimeout

    def locked(*a, **kw):
        raise LockTimeout("rules file locked")

    monkeypatch.setattr(rulefiles, "change", locked)
    editor.set_otherwise("deny")
    with pytest.raises(Refused, match="locked"):
        editor.save()


@pytest.mark.parametrize("change,gives", [
    ("otherwise", False),     # ask → deny gives nothing
    ("note", False),          # a note on the deny rule
    ("allow_added", True),    # a new allow rule, no request recorded
    ("deny_removed", True),   # the deny goes while an allow remains
    ("deny_moved_up", False),
    ("program_path", True),   # the program an allow rule names
])  # fmt: skip
def test_widening_is_warned_without_recorded_requests(editor, change, gives):
    if change == "otherwise":
        editor.set_otherwise("deny")
    elif change == "note":
        editor.update(1, {**editor.table(1), "note": "x"})
    elif change == "allow_added":
        editor.add({"program": "nas", "tool": "su", "action": "allow"})
    elif change == "deny_removed":
        editor.remove(1)
    elif change == "deny_moved_up":
        editor.move(1, 0)
    else:
        editor.set_program("nas", {"label": "NAS mount", "path": "/opt/nas"})
    assert editor.changes()[1] is gives


def test_a_program_only_a_deny_names_is_watched(editor):
    """Changing it may let its requests through to a later allow."""
    editor.set_program("web", {"path": "/usr/bin/web"})
    editor.add({"program": "web", "action": "deny"}, 0)
    editor.save()
    editor.set_program("web", {"path": "/usr/bin/other"})
    assert editor.changes()[1] is True


def test_package_allows_count_as_something_that_allows():
    from sesscred.editor.rules_edit import _widens

    old = {"rule": [{"program": "b", "from": "ssh", "action": "deny"}]}
    new = {"rule": []}
    assert _widens(old, new, packages=True) is True
    assert _widens(old, new, packages=False) is False


def test_a_revert_that_cannot_read_changes_nothing(editor):
    editor.set_otherwise("deny")
    before = editor.file.text, editor.rules
    editor.path.write_text('[[rule]]\nprogram = "nowhere"\naction = "allow"\n')
    with pytest.raises(Refused):
        editor.revert()
    assert (editor.file.text, editor.rules) == before and editor.dirty()
