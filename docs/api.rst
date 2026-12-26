Python API reference
====================

Compatibility policy
--------------------

sesscred is at version 0.x: nothing is stable yet. Pin and test the
version an integration uses. Incompatible changes to anything marked
provisional are announced in the release notes before release.

.. list-table::
   :header-rows: 1

   * - Interface
     - Status
   * - ``sesscred`` command: commands, options, output formats, exit
       statuses
     - Provisional
   * - ``sesscred-askpass``: prompts recognised and domains produced
       (``HOST[sudo]``, ``host[ssh]``, ``/path/key[ssh]``)
     - Provisional
   * - Configuration file formats: ``config.toml``,
       ``credentials.d``, ``rules.toml`` and ``rules.d``
     - Provisional
   * - Library functions, :class:`~sesscred.Credential`,
       :class:`~sesscred.EntryInfo` and the exceptions on this page
     - Provisional
   * - Store plug-in interface: :mod:`sesscred.stores` and
       :mod:`sesscred.schema`
     - Provisional
   * - Everything documented in :doc:`internals` and :doc:`modules`;
       cache storage layout; askpass and KeePassXC state files
     - Internal: may change in any release

Underscore-prefixed names are internal wherever they appear.

Library
-------

.. automodule:: sesscred

.. autofunction:: get_credentials

.. autofunction:: list_credentials

.. autofunction:: forget_credentials

.. autofunction:: save_credential

.. autoclass:: Credential
   :members: user, password

.. autoclass:: EntryInfo
   :members: domain, user, source, entry, stored, expires, pending,
      linked, allowed

Exceptions
----------

.. automodule:: sesscred.errors
   :members:

Store plug-ins
---------------

.. automodule:: sesscred.stores
   :members: Store, Reader, Writer, Found, Match, Saved, Conflict,
      StoreContext,
      capabilities, registry, register, unregister, Registered, GROUP,
      BUILTIN, RESERVED, TYPE_KEY

``StoreUnavailable`` is :class:`sesscred.errors.StoreUnavailable`,
re-exported here.

Settings schema
---------------

.. automodule:: sesscred.schema
   :members:
