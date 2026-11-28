# sesscred — Functional Design

Nov 28, 2026

sesscred is a session-scoped credential store. The name is used for both the command and the package.

## Purpose

sesscred supplies a username and password for a named *domain* to scripts and programs, asking for it at most once per login session. On the first request the credential is obtained from one of several configured password sources; later requests are served from a session cache that is discarded automatically when the session ends.

It is used both as a command-line tool and as a library function, `get_credentials()`.

## Core concepts

| Term | Meaning |
| --- | --- |
| Domain | Free-form key the caller asks for (a hostname, a service name). |
| Credential | A (domain, user, password) triple. A domain may hold credentials for several users. |
| Session cache | Store of credentials that lives exactly as long as the user's login session. |
| Cache backend | The mechanism that implements the session cache. Interchangeable. |
| Keyring name | Optional label that selects one of several independent caches. |
| Password source | Anything able to produce a credential for a domain: a password manager, a secrets service, an interactive prompt. |
| Interactive source | A source that asks the user. Always tried last. |
| allow_store | Whether a credential from a given source may be kept in the cache. |
| Requester | The chain of processes that invoked sesscred. |
| Permission prompt | Optional yes/no confirmation, shown to the user, before a source releases a credential. |

## Query flow

```
 Caller: CLI or get_credentials()
     │
     ▼
 ┌──────────────────────┐ hit
 │ Session cache        │─────────────────────────────────┐
 └──────────┬───────────┘                                 │
            │ miss                                        │
            ▼                                             │
 ┌──────────────────────┐ found   ┌──────────────────┐    │
 │ Non-interactive      │────────►│ Permission       │    │
 │ sources, in order    │◄────────│ prompt, if       │    │
 └──────────┬───────────┘ denied  │ required         │    │
            │ none                └────────┬─────────┘    │
            │ answered                     │ approved     │
            ▼                              ▼              │
 ┌──────────────────────┐ typed   ┌──────────────────┐    │
 │ Interactive source   │────────►│ Store in cache   │    │
 │ (GUI or tty)         │         │ if source allows │    │
 └──────────────────────┘         └────────┬─────────┘    │
                                           │              │
                                           ▼              │
                                  ┌──────────────────┐    │
                                  │ Return user +    │◄───┘
                                  │ password         │
                                  └──────────────────┘
```

1. Look the domain (and user, if given) up in the session cache. On a hit, return it.
2. On a miss, ask each configured non-interactive source in order. The first one that returns a credential wins.
3. If permission is required for that credential, ask the user. A refusal counts as "no match" and the next source is tried.
4. If no non-interactive source answers, ask the interactive source.
5. If the winning source allows it, store the credential in the cache.
6. Return the credential, or nothing if every source declined or the user cancelled.

Credentials returned from the cache are not subject to the permission prompt.

## Session cache

The cache must be shared by every process of the same user session, and must disappear without any explicit action when the session ends.

Required behaviour:

- Hold any number of (domain, user, password) entries; one entry per (domain, user) pair, a later store replacing an earlier one.
- Lookup by domain and user, or by domain alone (returning the first stored user for it).
- List entries as (domain, user) in a stable order, numbered from 1. Passwords are never listed.
- Remove a single entry, and clear all entries.
- Support several independent caches, selected by keyring name.
- Serialise concurrent access from separate processes.
- Readable only by the owning user.

### Cache backends

The cache is reached through one small interface so backends can be swapped by configuration or the `-b` option:

| Operation | Purpose |
| --- | --- |
| `open(name)` | Attach to the session's cache for this keyring name, creating it if absent |
| `get(domain, user=None)` | Return (user, password) or nothing |
| `set(domain, user, password)` | Store or replace an entry |
| `remove(domain, user)` | Delete one entry |
| `items()` | Iterate (domain, user) pairs |
| `clear()` | Delete all entries |

Examples of possible backends: the Linux kernel session keyring, a session daemon holding entries in memory, a desktop secrets service with a session-scoped collection. A backend that cannot run in the current environment reports itself unavailable, and the default backend is used.

## Password sources

Sources are consulted only on a cache miss, in the order given in the configuration. Each implements:

| Operation | Purpose |
| --- | --- |
| `is_ready()` | Whether the source can be used now; unready sources are skipped silently |
| `get_user_password(domain)` | Return (user, password) or nothing |
| `get_password(domain, user)` | Return password or nothing |
| `allow_store()` | Whether the last credential returned may be cached |

Rules:

- A source that has nothing for the domain, or fails, returns nothing and the next source is tried.
- Non-interactive sources (for example a password manager) are tried first. Each can map domains to its own entries through configuration and decide per entry whether caching is allowed.
- Exactly one interactive source is used, always last: a graphical dialog when a display is available, otherwise the terminal. It is only initialised if it is actually needed.
- Credentials typed by the user are always cacheable.

The interactive source has one more operation, `confirm(message) -> bool`, used by the permission prompt. It must default to "no": an interactive source that cannot ask a yes/no question denies.

## Permission prompt

A non-interactive source can be configured to ask the user before releasing a credential. The prompt goes through the interactive source's `confirm()`.

### Deciding whether to ask

Highest priority first:

1. The matched entry's own permission setting.
2. The first permission rule, in configured order, whose command alias matches any meaningful process in the requester chain, nearest first.
3. The source's default permission setting (no prompt if unset).

A command alias is a named list of criteria, so several rules can share it. An alias matches if any of its criteria matches; a criterion matches if all of its patterns match:

- Command: pattern on the process's executable path, or on the script path when the process is a shell running a script.
- Arguments: pattern on the process's remaining arguments, joined with spaces.

Either pattern may be omitted.

### Identifying the requester

Walk up the process tree from sesscred's parent, up to a fixed hop limit, stopping at init or on a cycle.

- A process is a shell if its name or executable is a known shell (`sh`, `bash`, `zsh`, `dash`, `fish`, …). Checking the executable also catches scripts started through a shebang line.
- For a shell, the script is its first non-option argument; `-c CMD` is an inline command, not a script.
- A process is meaningful if it is not a shell, or is a shell running a script file. Bare and `-c` shells are skipped when matching rules.

### What the prompt shows

- The domain and, if known, the source entry being released.
- The requester: when a rule triggered the prompt, only the process that matched it; otherwise the nearest few ancestors as "called by" lines.
- The controlling terminal, when one can be found.

## Library interface

```python
get_credentials(domain, user=None, refdir=None, name=None)
    -> (user, password)
list_credentials(refdir=None, name=None)
    -> [(domain, user), ...]
remove_credentials(domain=None, user=None, record=0,
                   refdir=None, name=None)
clear_credentials(refdir=None, name=None)
```

- `get_credentials` runs the query flow above. If `user` is given, only the password is asked for. Returns `(None, None)` when nothing was obtained.
- `remove_credentials` removes every entry matching all of the given filters; `record` is the 1-based number shown by the list.
- `refdir` selects the directory for session state; `name` selects the keyring.
- Strings or bytes are accepted; bytes are returned.

## Command-line interface

```
sesscred [OPTIONS] [DOMAIN] [USER]
```

`DOMAIN` and `USER` may be given positionally or with `--domain` / `--user`, but not both ways.

| Option | Short | Description |
| --- | --- | --- |
| `--query` | `-q` | Query credentials (default action) |
| `--list` | `-l` | List cached credentials, optionally filtered by domain, user or record |
| `--remove` | `-R` | Remove matching credentials; at least one filter is required |
| `--clear` | `-C` | Remove all cached credentials; no filters allowed |
| `--version` | `-V` | Show version and exit |
| `--check-config` | `-K` | Validate the configuration file and report problems |
| `--domain DOMAIN` | `-d` | Domain to query |
| `--user USER` | `-u` | Username |
| `--record N` | `-r` | Record number (for `--list` / `--remove`) |
| `--config FILE` | `-c` | Use this configuration file instead of the default |
| `--dir DIR` | `-D` | Directory for session state files |
| `--backend NAME` | `-b` | Cache backend to use |
| `--name NAME` | `-n` | Keyring name (independent caches) |

Query output is two lines on stdout, `user` then `password`. When stdout is a terminal the password is shown as `********`. Exit status is 0 when a credential was returned, 1 otherwise.

List output is a table with `Rec`, `Domain` and `User` columns.

## Configuration

The file format, its location and the names of its settings are left to the implementation. This section lists what must be configurable, not how.

The configuration file can be overridden with `-c`. A missing file means defaults: the default cache backend and the interactive source only.

| Scope | Settings |
| --- | --- |
| Session | Cache backend; directory for session state; default keyring name |
| Sources | Which non-interactive sources are used, and in what order |
| Interactive source | Which interactive sources may be used, in order of preference |
| Each non-interactive source | Its own connection settings; whether caching is allowed by default; whether a permission prompt is required by default; command aliases; permission rules |
| Each source entry | The domains it serves; source-specific lookup data; whether caching is allowed; whether a permission prompt is required |

Requirements:

- The command line overrides the file wherever both set the same thing (`-b`, `-D`, `-n`).
- Settings that are unknown, have the wrong type, or reference something undefined (such as a permission rule naming a missing alias) are reported as errors, both on load and by `--check-config`.

## Suggested implementation dependencies

These packages are recommended, not required by the design. Each one belongs to the component that uses it, so it is only needed when that component is installed.

| Package | Used by | Why |
| --- | --- | --- |
| `linux-keyctl` | Kernel keyring cache backend | Binds the kernel's key management calls directly (no `keyctl` command needed) |
| `keepassxc-proxy-client` | KeePassXC password source | Maintained client for KeePassXC's browser integration protocol |

**Kernel keyring backend with `linux-keyctl`.** The backend needs these kernel keyring operations:
- creating a named keyring linked to the session keyring;
- adding, searching, reading and invalidating or revoking `user` keys;
- listing and clearing a keyring;
- reading a key's description and permissions.

Storing each credential as a `user` key named `user@domain`, inside one keyring per keyring name, meets every requirement in the Session cache section. The kernel discards the keys when the session keyring is destroyed at logout.

**KeePassXC source with `keepassxc-proxy-client`.** The source connects to the KeePassXC browser integration socket. On first use it asks KeePassXC to associate a new client, which the user approves in KeePassXC. The association is saved to a file readable only by the user and tested again on each connection; if the test fails, the source associates again. It then looks up logins by URL for each requested domain. Per-entry lookup data in the configuration maps domains to KeePassXC URLs, entry titles and login names.

Do not depend on the unrelated PyPI package named `keyctl`. It wraps the `keyctl` command and does not provide this binding.

## Security requirements

- Session state files and directories are accessible only by the owning user.
- Passwords are never written to a terminal and never shown by `--list`.
- Secrets are not logged.
- A source must not cache a credential unless its configuration allows it.
- The permission prompt fails closed: no answer, a cancelled dialog or no available UI all mean "deny".
