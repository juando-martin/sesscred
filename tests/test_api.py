# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Juan D. Martin
import pytest

import sesscred
from sesscred.sources import Source, register


def test_register_refuses_reserved_names_and_non_sources():
    class S(Source):
        def find(self, domain, user, lookup):
            return None

    with pytest.raises(ValueError, match="reserved"):
        register("user", S)
    with pytest.raises(TypeError):
        register("x", object)


def test_forget_needs_a_domain_or_all_not_both():
    with pytest.raises(ValueError):
        sesscred.forget_credentials("example.com", all=True)
    with pytest.raises(ValueError):
        sesscred.forget_credentials()
