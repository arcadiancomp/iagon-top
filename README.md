# iagon-top

A hardened, single-file, zero-dependency `curses` TUI for monitoring Iagon V3 Linux storage nodes—either locally on the server console/SSH session or across a remote fleet over multiplexed SSH.

Built as a lightweight, read-only interim monitor while the new Iagon V3 web dashboard rolls out, and useful long term for headless server operators.

![iagon-top screenshot](docs/screenshot.png)

## Features

- **Single file, zero dependencies:** Python 3.7+ standard library only. Nothing to `pip install` or run as a background agent.
- **Fleet & single-node views:** Live overview table with aggregate fleet RX/TX rates, plus an at-a-glance KPI strip for the selected node.
- **Per-process telemetry:** Tracks `iagon-node` CPU % (with rolling multi-row graphs on tall terminals), memory/peak/swap (with `/proc/<pid>/status` fallback for cgroup v1 / older `systemd`), threads, open FDs vs. `LimitNOFILE`, uptime, and restart count.
- **Smart storage reporting:** Displays Iagon data usage vs. offered capacity alongside the host volume bar. Uses instant ZFS dataset metadata when available, otherwise bounded `du -sbx` (2s timeout, 60s cache, 10-minute backoff on very large trees) with automatic fallback to `df` on dedicated mountpoints.
- **Active relay sockets:** Live per-socket RX/TX rates, cumulative bytes, RTT (color-coded), `cwnd`, and TCP retransmit counts.
- **Filtered live journal:** Defaults to the current `systemd` invocation so stale pre-migration logs stay out of the way. Toggle full history (`a`) or `WARN`/`ERROR` only (`w`), and scroll smoothly.
- **Privacy-safe redaction:** Start with `--redact` or press `x` anytime to mask V3/V2 node IDs, hostnames, and local IPs for sharing screenshots.

## Requirements

- **Monitored node(s):** Linux with `systemd`/`journald`, GNU coreutils (`df`, `du`, `stat`, `timeout`), `iproute2` (`ss`), `procps-ng` (`ps`), and the official Iagon V3 node installation (`iagon-node` unit + `iagon-helper`).
- **Controller machine (running the TUI):** Python 3.7+ and OpenSSH client (for remote fleet mode). Windows users can run fleet mode from WSL2.
- **Terminal font:** For the default `unicode` glyph set, use a monospace font with full Unicode block-element support (e.g., **DejaVu Sans Mono**, **Cascadia Mono**, or **JetBrains Mono**). For `Consolas` or bitmap fonts, pass `--glyphs compat` or `--ascii`.

## Quick Start

### Local node

```bash
curl -fsSLO https://raw.githubusercontent.com/arcadiancomp/iagon-top/main/iagon_top.py
chmod 0755 iagon_top.py
sudo ./iagon_top.py
```

### Remote fleet (zero remote install)

Ensure each host's SSH key is already in `~/.ssh/known_hosts` (`StrictHostKeyChecking=yes` is enforced).

```bash
./iagon_top.py -i 3 \
  node1=root@node1.example.com:2222 \
  node2=root@192.0.2.10 \
  node3=root@192.0.2.11
```

Host format is `[label=]user@host[:port]` (wrap literal IPv6 addresses in brackets when specifying a port, e.g. `node1=root@[2001:db8::1]:2222`).

### Locked-down remote polling (recommended for non-root SSH)

To avoid wildcard `sudoers` rules, install the exact same script as root on each monitored node:

```bash
sudo install -o root -g root -m 0755 iagon_top.py /usr/local/bin/iagon_top.py
```

Add an exact, argument-pinned `sudoers` rule (`sudo visudo -f /etc/sudoers.d/iagon-monitor`):

```sudoers
iagon ALL=(root) NOPASSWD: /usr/local/bin/iagon_top.py --probe
```

Poll using `installed` mode:

```bash
./iagon_top.py --probe-mode installed node1=iagon@192.0.2.10
```

Optionally, pin a dedicated monitoring key in `~/.ssh/authorized_keys` on each node and poll with `--probe-mode forced`:

```text
command="/usr/bin/sudo -n /usr/local/bin/iagon_top.py --probe",restrict ssh-ed25519 AAAA... iagon-top-monitor
```

## CLI Options

| Flag | Default | Description |
| :--- | :--- | :--- |
| `-i, --interval SEC` | `3` | Polling interval in seconds (`1`–`60` adjustable live) |
| `-t, --timeout SEC` | `6` | SSH connection timeout in seconds |
| `--probe-mode MODE` | `inline` | `inline` (zero remote install), `installed`, or `forced` |
| `--remote-path PATH` | `/usr/local/bin/iagon_top.py` | Remote script path for `--probe-mode installed` |
| `--glyphs SET` | `unicode` | `unicode`, `compat` (Consolas-safe), or `ascii` |
| `--ascii` | off | Shorthand for `--glyphs ascii` |
| `--redact` | off | Mask Node IDs, hostnames, and local endpoint IPs |
| `--max-width COLS` | `0` | Center layout at max width (`0` = full terminal width) |
| `--probe` | — | Emit raw read-only telemetry once and exit (no other args allowed) |

## Keyboard Controls

| Key | Action |
| :--- | :--- |
| `↑` / `↓` or `k` / `j` | Select node |
| `a` | Toggle journal scope (current run vs. all history) |
| `w` | Toggle `WARN` / `ERROR` journal filter |
| `x` | Toggle redaction mode |
| `PgUp` / `PgDn` / `Home` / `End` | Scroll journal / jump to live tail |
| `+` / `-` | Increase / decrease refresh cadence |
| `p` | Pause / resume polling |
| `r` | Trigger immediate refresh |
| `q` | Quit |

## Security Model

- Read-only telemetry only; never writes to Iagon data directories, restarts services, or touches keys/wallets.
- `--probe` rejects all additional arguments at startup and runs under a minimal sanitized environment (`PATH`, `LC_ALL=C`, `umask 077`).
- SSH destinations are validated against strict allow-lists with `--` separation to prevent option injection, and invoked with `BatchMode=yes`, `StrictHostKeyChecking=yes`, `ClearAllForwardings=yes`, `ForwardAgent=no`, `ForwardX11=no`, `Tunnel=no`, `PermitLocalCommand=no`, and `RequestTTY=no`.
- SSH `ControlMaster` sockets live inside a private per-session `0700` temp directory using hashed `%C` names, explicitly terminated and removed on exit.
- Remote probe output is capped at 1 MiB per host and stripped of ANSI escapes, C0/C1 control characters, and Unicode bidirectional overrides before rendering.
- Data-directory cache files (`/run/iagon-top-probe` or `/run/user/$UID/iagon-top-probe`) verify non-symlink paths before reading or atomic replacement.

## License

MIT — see [LICENSE](LICENSE).
