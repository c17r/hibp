# hibp

A cross-platform CLI written in [Blood](https://github.com/anomalyco/blood) for querying the [Have I Been Pwned](https://haveibeenpwned.com/) v3 API across multiple people and email addresses, keeping a shared-drive-safe record of findings so unacknowledged items continue to appear in reports until you acknowledge them.

> [!NOTE]
> Blood's cryptography and TLS (`pkg/http`, `pkg/tls`, `std.crypto`) are currently pre-alpha and unaudited.

## Features

- **Native single binary** — compiled with Blood, zero runtime dependencies.
- **Multiple people & emails** — track any number of people, each with multiple email addresses.
- **Full HIBP v3 coverage** — checks breaches (including unverified, spam lists, retired, sensitive, malware, and stealer-log breaches), pastes, and stealer logs (when supported by your subscription & verified domains).
- **Auto-tuned rate limiting** — reads your subscription's RPM limit from `/subscription/status` and handles HTTP `429 Retry-After` automatically.
- **Persistent acknowledgments** — findings stay in the report until acknowledged per item (by short ID, interactively, or by filter), with optional notes and `unack` support.
- **Shared-drive safe storage** — single deterministic, human-readable JSON file written atomically with fsync + rename (no SQLite lock/WAL issues on cloud or network drives).
- **Cron-friendly** — `-q`/`--quiet` (no output unless there are unacknowledged findings), `--fail-on-findings` (exit code `2`), and `--format json`.
- **Typed effects & deterministic tests** — filesystem, environment, clock, stdio, signals, and HTTP are injected via Blood services, allowing full end-to-end tests in memory without network or disk I/O.

## Build

Requires [Blood](https://github.com/anomalyco/blood) (Clang 16+ for native builds).

```sh
# Build an optimized native binary
make build

# Typecheck & ownership check
make check

# Run soundness, style, and dead-code lints
make lint

# Run all unit and end-to-end tests
make test
```

Or run Blood directly:

```sh
blood check
blood lint
blood test
blood build hibp.main --release -o hibp
```

## Quick Start

1. **Point each machine at your shared drive data file** (stored locally per OS):
   ```sh
   ./hibp config set data-file /path/to/shared-drive/hibp-data.json
   ```
   *(Or set `HIBP_DATA_FILE` / pass `--data <path>`.)*

2. **Configure your paid HIBP API key** (stored locally with `0600` permissions, separate from the shared data file):
   ```sh
   ./hibp config set api-key YOUR_HIBP_API_KEY
   ```
   *(Or export `HIBP_API_KEY=YOUR_HIBP_API_KEY`.)*

3. **Add people and email addresses**:
   ```sh
   ./hibp person add "Alice" alice@example.com alice@work.com
   ./hibp person add "Bob" bob@example.com
   ./hibp email add "Bob" bob.alt@example.com
   ```

4. **Check for breaches, pastes, and stealer logs**:
   ```sh
   ./hibp check
   ```

5. **Acknowledge reviewed items**:
   ```sh
   # Interactive review
   ./hibp ack

   # By short ID (4+ char prefix works) with optional note
   ./hibp ack a3f91c2b --note "Changed password and enabled 2FA"

   # Bulk acknowledge (e.g., baseline historical breaches for a new email)
   ./hibp ack --email alice@example.com --note "Baseline reviewed"
   ```

6. **View reports offline** (no API calls):
   ```sh
   ./hibp report
   ./hibp report --details          # include full breach descriptions
   ./hibp report --acknowledged     # review acknowledged history
   ```

## Cron Example

Because cron emails output only when stdout is non-empty, `--quiet` makes scheduled runs silent until an unacknowledged breach exists:

```cron
0 9 * * 1 HIBP_API_KEY=... /usr/local/bin/hibp check --data /path/to/shared/hibp-data.json --quiet
```

## Filtering Options

All HIBP breach categories (unverified, spam lists, retired, sensitive, malware, stealer logs) and pastes are **included by default**. You can exclude specific categories per run or persistently via `hibp config set`:

- `--exclude-unverified` / `hibp config set exclude-unverified true`
- `--exclude-spam` / `hibp config set exclude-spam true`
- `--exclude-retired` / `hibp config set exclude-retired true`
- `--exclude-pastes` / `hibp config set exclude-pastes true`
- `--exclude-stealer-logs` / `hibp config set exclude-stealer-logs true`
