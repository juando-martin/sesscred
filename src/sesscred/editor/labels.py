# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Juan D. Martin
"""Human wording shared by the editor's forms and change summaries."""

POLICY = {
    "stores": "Look it up in",
    "cache": "Keep it for",
    "otherwise": "When no requester decides",
    "trusted": "Always allow these requesters",
    "blocked": "Never allow these requesters",
    "input": "Let me type it",
    "allow_session": "Offer Allow for this session",
    "save": "Save typed credentials in",
}

REQUESTER = {
    "chain": "Processes",
    "label": "Shown as",
    "priority": "Priority",
    "deny": "Refuse these domains",
    "ask": "Ask for these domains",
    "allow": "Allow these domains",
    "final": "Deny cannot be overridden",
    "show": "Show with the name",
    "text": "Dialog text",
}

GENERAL = {
    "wrappers": "Programs to inspect through",
    "scope_limits": "Stop inspecting at",
    "requester_dir": "Requester files directory",
    "ui": "Dialog programs",
    "timeout": "Dialog timeout (seconds)",
    "details": "Show all request details",
    "remember_requests": "Remember requests",
    "backend": "Cache backend",
    "name": "Cache name",
    "font": "Font",
}

STORE = {
    "type": "type",
    "start": "Start command",
    "get": "Get command",
    "save": "Save command",
    "format": "Output format",
    "json_password": "Password field",
    "json_user": "User field",
    "save_input": "Save input",
    "not_found": "Not-found result",
    "timeout": "Timeout (seconds)",
}

FIELDS = {"domain": "Domains", "user": "User"}

SECTIONS = {
    (): (
        "Programs and files",
        "Where sesscred may look and keep definitions.",
    ),
    ("defaults",): (
        "Defaults for every credential",
        "These settings apply when no credential block sets its own value.",
    ),
    ("prompt",): (
        "Dialogs",
        "How sesscred asks you before releasing or typing a credential.",
    ),
    ("session",): (
        "Cache",
        "Where credentials are kept for later requests in this session.",
    ),
    ("look",): (
        "Look",
        "Appearance shared by Tk dialogs and the configuration editor.",
    ),
}


def setting(key, where=""):
    """The human label of a setting, keeping store/requester keys local."""
    if isinstance(where, tuple):
        if where == ("defaults",):
            return POLICY.get(key, key)
        if where and where[0] in ("store", "source"):
            return STORE.get(key, key.replace("_", " ").capitalize())
        return GENERAL.get(key, FIELDS.get(key, key))
    if key in POLICY and (
        where.startswith("Defaults") or where.startswith("Block")
    ):
        return POLICY[key]
    if where.startswith("Requester"):
        return REQUESTER.get(key, key)
    if where.startswith("Store"):
        return STORE.get(key, key.replace("_", " ").capitalize())
    return GENERAL.get(key, FIELDS.get(key, key))
