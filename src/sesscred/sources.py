# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Juan D. Martin
"""The old name of :mod:`sesscred.stores` (before 0.6), for plug-ins.

Password *stores* used to be called *sources*. The names of the plug-in
interface are still found here; new code should use
:mod:`sesscred.stores`.
"""

from .stores import (  # noqa: F401
    CHOICE, INFO, TEXT, Conflict, Field, Found, Reader, Saved, Store,
    StoreContext, StoreUnavailable, Writer, capabilities, register,
    registry, unregister,
)  # fmt: skip

Source = Store
SourceContext = StoreContext
SourceUnavailable = StoreUnavailable
