Upgrading from 0.10
===================

``[requester.NAME]``, ``requesters.d``, ``requester_dir``,
``trusted``, ``blocked``, ``otherwise`` and ``confirm`` in
``config.toml``, ``wrappers`` and ``scope_limits`` are gone: sesscred
refuses to run while the configuration has any of them, and says so.
Nothing is handed out meanwhile, but ``sudo -A``, ssh and git fail
through sesscred until the configuration is converted, so convert it
first, then upgrade.

``tools/convert-rules.py`` writes the rules that decide as 0.10 did. It
is in sesscred's sources, not in the installed package, and it needs a
git clone of them: it takes 0.10.0's own code from the ``v0.10.0`` tag
and runs it in a separate process to get the old decisions (or give
``--old-src DIR``, a directory holding 0.10's ``sesscred`` package). It
needs Python 3.11 or later and nothing else.

1. With 0.10 still installed, in your desktop session (it also compares
   the requests recorded in it), convert into a new directory::

      git clone https://github.com/juando-martin/sesscred.git
      cd sesscred
      python3 tools/convert-rules.py --out ~/sesscred-converted

   It reads ``~/.config/sesscred/config.toml`` and its
   ``requesters.d`` (give another file as an argument) and never
   changes them. It writes:

   - ``rules.toml``: the rules, in an order that gives 0.10's decisions
     (``blocked`` and ``final`` denies first, then ``trusted``, then
     each requester's lists by descending priority), leaving out those
     that decide nothing the others do not;
   - ``config.toml``: your file without the removed settings, comments
     kept, with ``[recognize.NAME]`` tables for the old ``wrappers`` and
     ``scope_limits``;
   - ``report.txt``: what could not be converted (a chain naming three
     or more programs, which a rule cannot say), what is wider than
     before, and every request on which the old and the new rules
     decide differently, among sample requests for each old requester
     and domain and the requests recorded this session.

2. Read ``report.txt``. Fix ``rules.toml`` there by hand if something is
   wider than you want; ``sesscred rule example`` shows the format.

3. Keep a copy of your configuration, upgrade, and put the two files in
   place::

      cp -a ~/.config/sesscred ~/.config/sesscred.bak-0.10
      pipx upgrade sesscred          # or however you installed it
      cp ~/sesscred-converted/rules.toml ~/sesscred-converted/config.toml ~/.config/sesscred/
      sesscred config check

4. See what decides a request: ``sesscred rule explain 'myhost[sudo]'``
   from where it is made, and ``sesscred requester recent`` for the
   recent ones. ``sesscred edit`` shows the rules as sentences.

The old ``requesters.d`` is no longer read; delete it when you are
satisfied. If ``[prompt] ui`` lists dialogs, sesscred's own (``gtk``)
are used only if you add it there. To go back, reinstall 0.10.0 and
restore the copy::

   rm -rf ~/.config/sesscred && cp -a ~/.config/sesscred.bak-0.10 ~/.config/sesscred
