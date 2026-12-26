Command reference
=================

The following help is generated from the argparse definitions without
running any command. It is the source of truth for accepted arguments;
:doc:`getting-started` and :doc:`integration` explain how to use them.

``sesscred-askpass PROMPT`` answers one prompt like ``sesscred askpass
PROMPT``. Its only options, ``--help`` and ``--version``, count when they
are the only argument; any other text is a prompt. ``$SESSCRED_CONFIG``
selects the configuration and ``SESSCRED_VERBOSE=1`` explains on standard
error (``0``, ``false``, ``no``, ``off`` or empty leave it quiet).

.. sesscred-help::
