# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Juan D. Martin
"""Shared helpers of the tests."""


def no_confirm(text):
    """Configuration text with ``confirm = false`` in [defaults], unless
    it sets what to do: the default until 0.6, which the tests of other
    features use."""
    if "confirm =" in text or "otherwise =" in text:
        return text
    if "[defaults]\n" in text:
        return text.replace("[defaults]\n", "[defaults]\nconfirm = false\n", 1)
    return "defaults = { confirm = false }\n" + text
