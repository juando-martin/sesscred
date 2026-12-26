sesscred documentation
======================

sesscred gives any program that needs a user name and password (a
script, a mount, a web client, ``sudo``, ``ssh``, ...) the credential it
asks for, asking at most once per login session. Credentials come from
a password manager (KeePassXC) or from a dialog, and are kept in the
kernel session keyring until logout.

This manual separates user instructions, integration contracts, the
public Python interfaces, and internal reference material. Building it
never reads a configuration file, touches a keyring, starts a dialog or
contacts KeePassXC.

.. toctree::
   :maxdepth: 2

   getting-started
   configuration
   integration
   api
   internals
   modules
   cli
   sesscred-askpass
   git-credential-sesscred
   upgrading
   contributing
