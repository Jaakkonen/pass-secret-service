# Pass Secret Service

![GitHub Actions Workflow Status](https://img.shields.io/github/actions/workflow/status/grimsteel/pass-secret-service/release.yml?style=for-the-badge&logo=github)

Implementation of [`org.freedesktop.secrets`](https://specifications.freedesktop.org/secret-service-spec/latest/) using [`pass`](https://www.passwordstore.org/)

Secrets are stored in GPG files under `~/.password-store/secret-service`. Attributes are not encrypted.

## Installation

[![AUR Badge](https://img.shields.io/aur/version/pass-secret-service-bin?style=for-the-badge&logo=archlinux&label=AUR:%20BIN)](https://aur.archlinux.org/packages/pass-secret-service-bin)

[![AUR Badge](https://img.shields.io/aur/version/pass-secret-service-git?style=for-the-badge&logo=archlinux&label=AUR:%20GIT)](https://aur.archlinux.org/packages/pass-secret-service-git)

There are prebuilt binaries for `x86_64-unknown-linux-gnu` on the Releases page.

### Building from source

Does not require any additional dependencies to build (uses a pure-rust D-Bus implementation)

```sh
cargo build --release
```

A systemd user unit and a D-Bus session activation file are located in the `systemd` directory

## Usage

```
Usage: pass-secret-service [-d <path>] [-f] [-n] [--secret-cache-ttl <secret-cache-ttl>] [-V] [--log-level <log-level>] [<command>] [<args>]

Background daemon for pass-secret-service: An implementation of org.freedesktop.secrets using pass

Options:
  -d, --path        location of the password store. Will fall back to
                    $PASSWORD_STORE_DIR, or $HOME/.password-store if not set.
  -f, --forget-password-on-lock
                    make gpg-agent forget the cached key password when any
                    collection is locked
  -n, --notify-on-access
                    send a desktop notification via org.freedesktop.Notifications
                    whenever a secret is accessed
  --secret-cache-ttl
                    keep decrypted secrets in memory for this many seconds after
                    decrypting them, so repeated reads skip gpg. Off (0) by
                    default
  -V, --version     print the current version
  --log-level       log level (overridden by $RUST_LOG environment variable)
                    uses env_logger syntax
  --help, help      display usage information

Commands:
  run-service       Run the secret-service provider
  last-accessor     Retrieve the last application to access the specified secret
```

The subcommand is optional; ommitting it defaults to `run-service`.

### Access notifications (`--notify-on-access`)

Pass `-n` / `--notify-on-access` to send a desktop notification via `org.freedesktop.Notifications` every time a secret value is read. Each notification includes the secret label, the accessing application name, its PID, and UID.

```sh
pass-secret-service -n
pass-secret-service run-service --notify-on-access
```

With systemd D-Bus activation, this can be configured with a drop in:
```sh
systemctl --user edit pass-secret-service.service
```

```toml
[Service]
ExecStart=
ExecStart=/usr/bin/pass-secret-service -n
```

### Caching decrypted secrets (`--secret-cache-ttl`)

Every read of a secret runs `gpg --decrypt`. With a key on a smartcard or a TPM each decryption can take a noticeable fraction of a second, and gpg-agent runs them one at a time. Clients such as CLI tools that read the same secret on every run then wait for it every time.

Off by default. With `--secret-cache-ttl <seconds>`, a decrypted secret is kept in the service's memory for that many seconds after it was decrypted, and reads of it in that time skip gpg. Reading a cached secret does not extend its time. Time spent suspended counts: a secret is never served after its time is up, and its memory is freed within a minute of resuming. The value is not capped. A cached secret is dropped early when the item is changed or deleted (also when this is done with `pass` or `git` directly on the store, which is noticed from the file's inode, size and timestamps; on a file system with coarse timestamps, a rewrite within the same timestamp tick as the decryption can go unnoticed until the time is up), when its collection is deleted, and on any `Lock` call. The service never writes cached secrets to disk, but its memory is not locked, so the system may swap it out. Everything is gone when the service exits.

While a secret is cached it can be read without gpg, so it is available even if gpg-agent has since forgotten the passphrase or the card was removed. Locking the screen or suspending does not clear it unless something sends the service a `Lock` call. Access notifications and last-access tracking work the same for cached reads.

```sh
pass-secret-service --secret-cache-ttl 600
```

### Getting the last secret accessor (#20)

The service stores information about the last accessor for each secret in memory.

Whenever a process requests a secret (not attributes/other metadata), the PID, UID, and program name are stored.

These can be retrieved with the `last-accessor` subcommand with the secret ID:

```
Usage: pass-secret-service last-accessor <id> [-C <collection>] [-A <alias>]

Retrieve the last application to access the specified secret

Positional Arguments:
  id                the secret ID. use `secret-tool search` to find

Options:
  -C, --collection  the collection of the secret. Takes precedence over --alias
  -A, --alias       the collection alias of the secret. `default` if neither
                    this nor --collection is given.
  --help, help      display usage information
```

**Example output**:
```
[INFO  pass_secret_service] The last access of collection/default/abcd123 was 15m 41s ago:
[INFO  pass_secret_service]   User: 1000
[INFO  pass_secret_service]   Program: gh (PID 123456)
[INFO  pass_secret_service]   Timestamp: Sun, 1 Jan 2026 01:23:45
```
