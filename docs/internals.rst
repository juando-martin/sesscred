Implementation reference
========================

These modules are documented for maintainers, not as integration
interfaces (see :doc:`api` for the compatibility policy). The design
document is the authoritative record of decisions and safety rules; the
summaries below come from the source docstrings, and the source links
show the rest.

Decision records
----------------

* :download:`Design: threat model, sessions, policy, implementation <../DESIGN.md>`
* :download:`README <../README.md>`

Query flow and policy
---------------------

.. automodule:: sesscred.engine
   :members:
   :exclude-members: Credential

.. automodule:: sesscred.refusals
   :members:

.. automodule:: sesscred.config
   :members:

Rules
-----

.. automodule:: sesscred.rules
   :members:

.. automodule:: sesscred.rulefiles
   :members:

.. automodule:: sesscred.always
   :members:

Requesters
----------

.. automodule:: sesscred.process
   :members:

.. automodule:: sesscred.recognize
   :members:

.. automodule:: sesscred.requester
   :members:

.. automodule:: sesscred.wording
   :members:

.. automodule:: sesscred.editor.model
   :members:

.. automodule:: sesscred.editor.files
   :members:

.. automodule:: sesscred.editor.mainfile
   :members:

.. automodule:: sesscred.editor.general
   :members:

.. automodule:: sesscred.editor.cached
   :members:

.. automodule:: sesscred.editor.help
   :members:

.. automodule:: sesscred.editor.credentials
   :members:

.. automodule:: sesscred.editor.recognition
   :members:

Cache
-----

.. automodule:: sesscred.cache
   :members:
   :exclude-members: EntryInfo

.. automodule:: sesscred.cache.keyring
   :members:

Stores and dialogs
-------------------

.. automodule:: sesscred.stores.keepassxc
   :members:

.. automodule:: sesscred.stores.secretservice
   :members:

.. automodule:: sesscred.stores.command
   :members:

.. automodule:: sesscred.prompt
   :members:

.. automodule:: sesscred.ui
   :members: ask, select, wrap

.. automodule:: sesscred.ui.base
   :members:

.. automodule:: sesscred.ui.lines
   :members:

Askpass helper
--------------

.. automodule:: sesscred.questions
   :members:

.. automodule:: sesscred.askpass
   :members:
