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
   * - Configuration file format, version 1
     - Provisional
   * - Library functions, :class:`~sesscred.Credential`,
       :class:`~sesscred.EntryInfo` and the exceptions on this page
     - Provisional
   * - Source plug-in interface: :mod:`sesscred.sources` and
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
      linked

Exceptions
----------

.. automodule:: sesscred.errors
   :members:

Source plug-ins
---------------

.. automodule:: sesscred.sources
   :members: Source, Reader, Writer, Found, Saved, Conflict, SourceContext,
      capabilities, registry, register, unregister, Registered, GROUP,
      BUILTIN, RESERVED, TYPE_KEY

``SourceUnavailable`` is :class:`sesscred.errors.SourceUnavailable`,
re-exported here.

Settings schema
---------------

.. automodule:: sesscred.schema
   :members:
