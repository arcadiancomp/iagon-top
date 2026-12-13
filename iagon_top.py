#!/usr/bin/env python3
"""
iagon_top.py — Hardened, single-file, zero-dependency curses TUI for Iagon V3 Linux nodes.

Usage:
  Local node (console or SSH session):
    sudo ./iagon_top.py

  Remote fleet, zero remote install ([label=]user@host[:port]):
    ./iagon_top.py -i 3 \
      node1=root@node1.example.com:2222 \
      node2=root@192.0.2.10 \
      node3=root@192.0.2.11

  Remote fleet with locked-down sudoers (install this file to /usr/local/bin/iagon_top.py):
    ./iagon_top.py --probe-mode installed node1=iagon@192.0.2.10

  Privacy-safe screenshot mode:
    sudo ./iagon_top.py --redact
"""

import argparse
from collections import deque
import concurrent.futures
import curses
import dataclasses
import datetime
import locale
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from typing import Deque, Dict, List, Optional, Tuple

DEFAULT_REMOTE_PATH = "/usr/local/bin/iagon_top.py"
SAFE_ENV = {
    "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
    "LC_ALL": "C",
}
UNSET_U64 = (1 << 64) - 1
HIST_LEN = 160
MAX_PROBE_BYTES = 1024 * 1024  # 1 MiB ceiling per host response

# Strict allow-lists for SSH targets (blocks option injection and whitespace).
HOST_DEST_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._@:\[\]-]{0,252}$")
LABEL_RE = re.compile(r"^[A-Za-z0-9._-]{1,32}$")
ABS_PATH_RE = re.compile(r"^/[A-Za-z0-9._/-]+$")

# Match iagon-helper's Data suffix from the right so commas inside paths stay intact.
DATA_SUFFIX_RE = re.compile(r"^(.*?),\s*([0-9]+(?:\.[0-9]+)?\s*[KMGTPE]?i?B\s+free.*)$", re.IGNORECASE)

# Terminal escape / control / Unicode bidi override stripping.
ANSI_RE = re.compile(
    r"\x1b(?:\][^\x07\x1b]*(?:\x07|\x1b\\)|\[[0-?]*[ -/]*[@-~]|[@-Z\\-_])"
)
CTRL_BIDI_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]")

HEX64_RE = re.compile(r"(?<![0-9a-fA-F])([0-9a-fA-F]{64})(?![0-9a-fA-F])")
HEX24_RE = re.compile(r"(?<![0-9a-fA-F])([0-9a-fA-F]{24})(?![0-9a-fA-F])")

EMBEDDED_PROBE = r"""
set -u
umask 077
export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
export LC_ALL="C"

MY_UID=$(id -u)
if [ "$MY_UID" -eq 0 ]; then SUDO=""; else SUDO="sudo -n"; fi
UNIT="iagon-node"
DU_TTL=60
DU_TIMEOUT_TTL=600

printf '===HOSTNAME===\n'
HOST_RAW=$(uname -n 2>/dev/null)
printf '%s\n' "${HOST_RAW%%.*}"

printf '===HELPER===\n'
HELPER_OUT=$($SUDO iagon-helper --status 2>&1)
printf '%s\n' "$HELPER_OUT"

printf '===SYSTEMD===\n'
systemctl show "$UNIT" \
  --property=ActiveState,SubState,MainPID,MemoryCurrent,MemoryPeak,MemorySwapCurrent,CPUUsageNSec,ActiveEnterTimestamp,NRestarts,TasksCurrent,LimitNOFILE,InvocationID \
  --no-pager 2>/dev/null

PID=$(systemctl show "$UNIT" --property=MainPID --value 2>/dev/null)
INV_ID=$(systemctl show "$UNIT" --property=InvocationID --value 2>/dev/null)

printf '===PROC_META===\n'
case "$PID" in
  ''|*[!0-9]*|0) ;;
  *)
    ETIMES=$(ps -o etimes= -p "$PID" 2>/dev/null | tr -d ' ')
    FDS=$($SUDO ls -1 "/proc/$PID/fd" 2>/dev/null | wc -l | tr -d ' ')
    printf 'etimes=%s\nfds=%s\n' "$ETIMES" "$FDS"
    ;;
esac

printf '===PROC_STATUS===\n'
case "$PID" in
  ''|*[!0-9]*|0) ;;
  *)
    awk '/^(VmRSS|VmHWM|VmSwap|Threads):/ {print $1, $2}' "/proc/$PID/status" 2>/dev/null
    ;;
esac

printf '===PROC_IO===\n'
case "$PID" in
  ''|*[!0-9]*|0) ;;
  *)
    $SUDO cat -- "/proc/$PID/io" 2>/dev/null
    ;;
esac

printf '===SOCKETS===\n'
$SUDO ss -tunpi 2>/dev/null

DATA_DIR=$(printf '%s\n' "$HELPER_OUT" | awk '
  /^Data[ \t]+/ {
    sub(/^Data[ \t]+/, "")
    if (match($0, /,[ \t]*[0-9]+(\.[0-9]+)?[ \t]*[KMGTPEkmgtpe]?i?[Bb][ \t]+free/)) {
      print substr($0, 1, RSTART - 1)
    } else {
      sub(/,.*/, "")
      print
    }
    exit
  }')
CLEAN_DIR=$(printf '%s' "$DATA_DIR" | tr -d '\r\n')
case "$DATA_DIR" in
  /*) [ "$DATA_DIR" = "$CLEAN_DIR" ] || DATA_DIR="" ;;
  *) DATA_DIR="" ;;
esac

printf '===DISK===\n'
if [ -n "$DATA_DIR" ] && [ -d "$DATA_DIR" ]; then
  df -B1 --output=size,used,avail -- "$DATA_DIR" 2>/dev/null | awk 'NR==2 {print $1, $2, $3}'
fi

printf '===DATA_USAGE===\n'
if [ -n "$DATA_DIR" ] && [ -d "$DATA_DIR" ]; then
  DIR_DEV=$(stat -c %d -- "$DATA_DIR" 2>/dev/null || printf '')
  PAR_DEV=$(stat -c %d -- "$(dirname -- "$DATA_DIR")" 2>/dev/null || printf '')
  if [ -n "$DIR_DEV" ] && [ -n "$PAR_DEV" ] && [ "$DIR_DEV" != "$PAR_DEV" ]; then
    printf 'is_mount=1\n'
  else
    printf 'is_mount=0\n'
  fi

  # 1. Instant ZFS dataset usage when DATA_DIR is a ZFS mountpoint.
  ZFS_USED=""
  if command -v zfs >/dev/null 2>&1; then
    ZFS_USED=$(zfs list -Hpo used,mountpoint 2>/dev/null | awk -F'\t' -v d="$DATA_DIR" '$2 == d {print $1; exit}')
  fi
  case "$ZFS_USED" in
    ''|*[!0-9]*) ZFS_USED="" ;;
  esac

  if [ -n "$ZFS_USED" ]; then
    printf 'bytes=%s\nage=0\nsrc=zfs\n' "$ZFS_USED"
  else
    # 2. Private, non-symlink cache directory for bounded du -sbx.
    if [ "$MY_UID" -eq 0 ]; then
      CACHE_DIR="/run/iagon-top-probe"
    elif [ -d "/run/user/$MY_UID" ] && [ ! -L "/run/user/$MY_UID" ] && [ -w "/run/user/$MY_UID" ]; then
      CACHE_DIR="/run/user/$MY_UID/iagon-top-probe"
    else
      CACHE_DIR=""
    fi
    CACHE_FILE="${CACHE_DIR:+$CACHE_DIR/du.cache}"
    NOW=$(date +%s 2>/dev/null || printf '0')
    HIT=0

    if [ -n "$CACHE_FILE" ] && [ -d "$CACHE_DIR" ] && [ ! -L "$CACHE_DIR" ] && [ -f "$CACHE_FILE" ] && [ ! -L "$CACHE_FILE" ] && [ -r "$CACHE_FILE" ]; then
      MTIME=$(stat -c %Y -- "$CACHE_FILE" 2>/dev/null || printf '0')
      AGE=$((NOW - MTIME))
      C_VAL=$(tr -cd '0-9a-z' < "$CACHE_FILE")
      if [ "$C_VAL" = "timeout" ] && [ "$AGE" -ge 0 ] && [ "$AGE" -lt "$DU_TIMEOUT_TTL" ]; then
        printf 'status=timeout\nage=%s\nttl=%s\n' "$AGE" "$DU_TIMEOUT_TTL"
        HIT=1
      else
        case "$C_VAL" in
          ''|*[!0-9]*) ;;
          *)
            if [ "$AGE" -ge 0 ] && [ "$AGE" -lt "$DU_TTL" ]; then
              printf 'bytes=%s\nage=%s\nsrc=du\n' "$C_VAL" "$AGE"
              HIT=1
            fi
            ;;
        esac
      fi
    fi

    if [ "$HIT" -eq 0 ]; then
      DU_OUT=$(timeout 2 $SUDO du -sbx -- "$DATA_DIR" 2>/dev/null)
      DU_RC=$?
      if [ "$DU_RC" -eq 124 ]; then
        if [ -n "$CACHE_DIR" ] && [ ! -L "$CACHE_DIR" ] && install -d -m 0700 -- "$CACHE_DIR" 2>/dev/null; then
          TMP_FILE="$CACHE_FILE.tmp.$$"
          rm -f -- "$TMP_FILE" 2>/dev/null
          printf 'timeout\n' > "$TMP_FILE" 2>/dev/null && mv -f -- "$TMP_FILE" "$CACHE_FILE" 2>/dev/null
        fi
        printf 'status=timeout\nage=0\nttl=%s\n' "$DU_TIMEOUT_TTL"
      else
        FRESH_BYTES=$(printf '%s\n' "$DU_OUT" | awk '{print $1; exit}')
        case "$FRESH_BYTES" in
          ''|*[!0-9]*) ;;
          *)
            if [ -n "$CACHE_DIR" ] && [ ! -L "$CACHE_DIR" ] && install -d -m 0700 -- "$CACHE_DIR" 2>/dev/null; then
              TMP_FILE="$CACHE_FILE.tmp.$$"
              rm -f -- "$TMP_FILE" 2>/dev/null
              printf '%s\n' "$FRESH_BYTES" > "$TMP_FILE" 2>/dev/null && mv -f -- "$TMP_FILE" "$CACHE_FILE" 2>/dev/null
            fi
            printf 'bytes=%s\nage=0\nsrc=du\n' "$FRESH_BYTES"
            ;;
        esac
      fi
    fi
  fi
fi

case "$INV_ID" in
  ''|*[!0-9a-fA-F]*) INV_ID="" ;;
esac

printf '===RUN_COUNTS===\n'
if [ -n "$INV_ID" ]; then
  $SUDO journalctl "_SYSTEMD_INVOCATION_ID=$INV_ID" --no-pager -o cat 2>/dev/null | awk '
    /ERROR/ {e++}
    /WARN/ {w++}
    /relay drains/ {d++}
    END {printf "%d %d %d\n", e+0, w+0, d+0}'
fi

printf '===JOURNAL_UP===\n'
$SUDO journalctl -u "$UNIT" --grep='iagon-node up' -n 1 --no-pager -o cat 2>/dev/null || \
  $SUDO journalctl -u "$UNIT" -n 500 --no-pager -o cat 2>/dev/null | grep 'iagon-node up' | tail -n 1

printf '===JOURNAL_INV===\n'
if [ -n "$INV_ID" ]; then
  $SUDO journalctl "_SYSTEMD_INVOCATION_ID=$INV_ID" -n 100 --no-pager -o short-iso 2>/dev/null
fi

printf '===JOURNAL_ALL===\n'
$SUDO journalctl -u "$UNIT" -n 100 --no-pager -o short-iso 2>/dev/null
"""

GLYPH_SETS: Dict[str, Dict[str, str]] = {
    "unicode": {
        "tl": "╭", "tr": "╮", "bl": "╰", "br": "╯",
        "h": "─", "v": "│",
        "dot": "●", "hollow": "○", "arrow": "→", "ptr": "▸",
        "dn": "↓", "up": "↑",
        "bar_full": "█", "bar_empty": "░",
        "tick_full": "━", "tick_empty": "─",
        "spark": "▁▂▃▄▅▆▇█",
        "spin": "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏",
    },
    "compat": {
        "tl": "┌", "tr": "┐", "bl": "└", "br": "┘",
        "h": "─", "v": "│",
        "dot": "●", "hollow": "○", "arrow": "->", "ptr": ">",
        "dn": "v", "up": "^",
        "bar_full": "█", "bar_empty": "░",
        "tick_full": "═", "tick_empty": "─",
        "spark": "·▄█",
        "spin": "|/-\\",
    },
    "ascii": {
        "tl": "+", "tr": "+", "bl": "+", "br": "+",
        "h": "-", "v": "|",
        "dot": "*", "hollow": "o", "arrow": "->", "ptr": ">",
        "dn": "v", "up": "^",
        "bar_full": "#", "bar_empty": "-",
        "tick_full": "=", "tick_empty": "-",
        "spark": " .:-=+*#",
        "spin": "|/-\\",
    },
}


@dataclasses.dataclass(frozen=True)
class HostTarget:
    label: str
    destination: Optional[str] = None
    port: Optional[int] = None


@dataclasses.dataclass
class SocketInfo:
    proto: str
    local: str
    peer: str
    bytes_sent: int
    bytes_recv: int
    rx_rate: float = 0.0
    tx_rate: float = 0.0
    rtt_ms: Optional[float] = None
    cwnd: Optional[int] = None
    retrans_total: int = 0


@dataclasses.dataclass
class NodeState:
    label: str
    last_updated: float = 0.0
    error: str = ""
    hostname: str = "-"

    # iagon-helper --status
    node_status: str = "-"
    version: str = "-"
    data_dir: str = "-"
    data_desc: str = "-"
    offered_label: str = "-"
    offered_bytes: int = 0
    relay_status: str = "-"
    relay_since: str = "-"
    classic_info: str = "-"
    helper_raw_err: str = ""

    # systemd & process
    active_state: str = "-"
    sub_state: str = "-"
    main_pid: int = 0
    uptime_sec: Optional[int] = None
    mem_current: Optional[int] = None
    mem_peak: Optional[int] = None
    mem_swap: Optional[int] = None
    cpu_nsec: Optional[int] = None
    cpu_pct: float = 0.0
    started_at: str = "-"
    restarts: str = "-"
    threads: Optional[int] = None
    open_fds: Optional[int] = None
    limit_nofile: Optional[int] = None

    # storage capacity (bytes)
    fs_total: int = 0
    fs_used: int = 0
    fs_avail: int = 0
    data_is_mount: bool = False
    iagon_used_bytes: Optional[int] = None
    du_src: str = ""
    du_age_sec: Optional[int] = None
    du_timeout_rem: Optional[int] = None

    # disk I/O (/proc/<pid>/io)
    io_read_bytes: Optional[int] = None
    io_write_bytes: Optional[int] = None
    io_read_rate: float = 0.0
    io_write_rate: float = 0.0

    # network I/O (ss -tunpi)
    sockets: List[SocketInfo] = dataclasses.field(default_factory=list)
    sock_counters: Dict[Tuple[str, str], Tuple[int, int]] = dataclasses.field(default_factory=dict)
    net_rx_rate: float = 0.0
    net_tx_rate: float = 0.0
    net_rx_total: int = 0
    net_tx_total: int = 0
    avg_rtt_ms: Optional[float] = None
    total_retrans: int = 0

    # rolling rate histories
    cpu_hist: Deque[float] = dataclasses.field(default_factory=lambda: deque(maxlen=HIST_LEN))
    rx_hist: Deque[float] = dataclasses.field(default_factory=lambda: deque(maxlen=HIST_LEN))
    tx_hist: Deque[float] = dataclasses.field(default_factory=lambda: deque(maxlen=HIST_LEN))
    dr_hist: Deque[float] = dataclasses.field(default_factory=lambda: deque(maxlen=HIST_LEN))
    dw_hist: Deque[float] = dataclasses.field(default_factory=lambda: deque(maxlen=HIST_LEN))

    # journal
    node_id: str = "-"
    shards: str = "-"
    held: str = "-"
    run_errors: int = 0
    run_warns: int = 0
    run_drains: int = 0
    journal_inv: List[str] = dataclasses.field(default_factory=list)
    journal_all: List[str] = dataclasses.field(default_factory=list)


def sanitize(text: str) -> str:
    if not text:
        return ""
    return CTRL_BIDI_RE.sub("", ANSI_RE.sub("", text))


def redact_ids(text: str, enabled: bool) -> str:
    if not enabled or not text:
        return text
    text = HEX64_RE.sub(lambda m: f"{m.group(1)[:6]}...{m.group(1)[-6:]}", text)
    text = HEX24_RE.sub(lambda m: f"{m.group(1)[:6]}...{m.group(1)[-4:]}", text)
    return text


def redact_endpoint(endpoint: str, enabled: bool) -> str:
    if not enabled or not endpoint:
        return endpoint
    if ":" in endpoint:
        _host, port = endpoint.rsplit(":", 1)
        return f"[redacted]:{port}"
    return "[redacted]"


def parse_host_spec(spec: str) -> HostTarget:
    if not spec or any(ch.isspace() for ch in spec):
        raise ValueError(f"Invalid host specification: {spec!r}")
    if "=" in spec:
        label, target = spec.split("=", 1)
    else:
        label, target = "", spec

    port: Optional[int] = None
    if (target.count(":") == 1 or "]:" in target) and not target.endswith("]"):
        host_part, port_part = target.rsplit(":", 1)
        if port_part.isdigit():
            port = int(port_part)
            if not (1 <= port <= 65535):
                raise ValueError(f"Port out of range (1-65535): {port}")
            target = host_part

    if target.startswith("-") or not HOST_DEST_RE.match(target):
        raise ValueError(f"Unsafe or malformed SSH destination: {target!r}")

    host_only = target.rsplit("@", 1)[-1]
    if not host_only or host_only.startswith("-"):
        raise ValueError(f"Unsafe or malformed hostname in: {target!r}")

    if not label:
        raw_lbl = host_only.strip("[]")
        label = re.sub(r"[^A-Za-z0-9._-]", "_", raw_lbl)[:32] or "node"
    elif not LABEL_RE.match(label):
        raise ValueError(f"Invalid label {label!r} (use 1-32 alphanumeric, '.', '_', or '-' chars)")

    return HostTarget(label=label, destination=target, port=port)


def split_sections(raw: str) -> Dict[str, str]:
    sections: Dict[str, List[str]] = {}
    current: Optional[str] = None
    for line in raw.splitlines():
        m = re.fullmatch(r"===([A-Z0-9_]+)===", line.strip())
        if m:
            current = m.group(1)
            sections[current] = []
        elif current is not None:
            sections[current].append(line)
    return {k: "\n".join(v).strip() for k, v in sections.items()}


def parse_int(val: str) -> Optional[int]:
    val = val.strip()
    if not val or not val.isdigit():
        return None
    n = int(val)
    return None if n >= UNSET_U64 else n


def parse_offered(desc: str) -> Tuple[str, int]:
    m = re.search(r"offering\s+([0-9]+(?:\.[0-9]+)?)\s*([KMGTPE]?i?B)", desc, re.IGNORECASE)
    if not m:
        return "-", 0
    num = float(m.group(1))
    unit = m.group(2)
    u_up = unit.upper()
    si_map = {"B": 1, "KB": 10**3, "MB": 10**6, "GB": 10**9, "TB": 10**12, "PB": 10**15, "EB": 10**18}
    iec_map = {"KIB": 1024, "MIB": 1024**2, "GIB": 1024**3, "TIB": 1024**4, "PIB": 1024**5, "EIB": 1024**6}
    mult = iec_map.get(u_up) or si_map.get(u_up) or 1
    return f"{m.group(1)} {unit}", int(num * mult)


def parse_sockets(raw: str) -> List[SocketInfo]:
    results: List[SocketInfo] = []
    lines = raw.splitlines()
    i = 0
    while i < len(lines):
        line = lines[i]
        if line and not line[0].isspace() and '"iagon-node"' in line:
            parts = line.split()
            if len(parts) >= 6:
                proto = sanitize(parts[0])[:6]
                local = sanitize(parts[4])[:48]
                peer = sanitize(parts[5])[:48]
                detail = ""
                if i + 1 < len(lines) and lines[i + 1][:1].isspace():
                    detail = lines[i + 1]
                    i += 1
                ms = re.search(r"bytes_sent:(\d+)", detail)
                mr = re.search(r"bytes_received:(\d+)", detail)
                mt = re.search(r"rtt:([0-9.]+)/", detail)
                mc = re.search(r"\bcwnd:(\d+)", detail)
                mret = re.search(r"\bretrans:\d+/(\d+)", detail)
                results.append(
                    SocketInfo(
                        proto=proto,
                        local=local,
                        peer=peer,
                        bytes_sent=int(ms.group(1)) if ms else 0,
                        bytes_recv=int(mr.group(1)) if mr else 0,
                        rtt_ms=float(mt.group(1)) if mt else None,
                        cwnd=int(mc.group(1)) if mc else None,
                        retrans_total=int(mret.group(1)) if mret else 0,
                    )
                )
        i += 1
    return results


def build_probe_cmd(
    target: HostTarget,
    remote_path: str,
    probe_mode: str,
    timeout: int,
    ctrl_dir: str,
) -> Tuple[List[str], bool]:
    if target.destination is None:
        return ["/bin/sh", "-s"], True

    cmd = [
        "ssh",
        "-o", "BatchMode=yes",
        "-o", "StrictHostKeyChecking=yes",
        "-o", "ClearAllForwardings=yes",
        "-o", "ForwardAgent=no",
        "-o", "ForwardX11=no",
        "-o", "Tunnel=no",
        "-o", "PermitLocalCommand=no",
        "-o", "RequestTTY=no",
        "-o", f"ConnectTimeout={timeout}",
        "-o", "ServerAliveInterval=5",
        "-o", "ServerAliveCountMax=2",
        "-o", "ControlMaster=auto",
        "-o", f"ControlPath={os.path.join(ctrl_dir, '%C')}",
        "-o", "ControlPersist=30",
    ]
    if target.port is not None:
        cmd.extend(["-p", str(target.port)])
    cmd.extend(["--", target.destination])

    if probe_mode == "installed":
        cmd.append(f"sudo -n {remote_path} --probe")
        return cmd, False
    if probe_mode == "forced":
        cmd.append("iagon-top-probe")
        return cmd, False
    cmd.append("/bin/sh -s")
    return cmd, True


def close_ssh_masters(ctrl_dir: str) -> None:
    try:
        entries = os.listdir(ctrl_dir)
    except OSError:
        return
    for name in entries:
        sock = os.path.join(ctrl_dir, name)
        try:
            subprocess.run(
                ["ssh", "-S", sock, "-O", "exit", "placeholder"],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=2,
            )
        except (OSError, subprocess.TimeoutExpired):
            pass


def poll_host(
    target: HostTarget,
    prev: Optional[NodeState],
    remote_path: str,
    probe_mode: str,
    timeout: int,
    ctrl_dir: str,
) -> NodeState:
    now = time.monotonic()
    state = NodeState(
        label=target.label,
        cpu_hist=deque(prev.cpu_hist, maxlen=HIST_LEN) if prev else deque(maxlen=HIST_LEN),
        rx_hist=deque(prev.rx_hist, maxlen=HIST_LEN) if prev else deque(maxlen=HIST_LEN),
        tx_hist=deque(prev.tx_hist, maxlen=HIST_LEN) if prev else deque(maxlen=HIST_LEN),
        dr_hist=deque(prev.dr_hist, maxlen=HIST_LEN) if prev else deque(maxlen=HIST_LEN),
        dw_hist=deque(prev.dw_hist, maxlen=HIST_LEN) if prev else deque(maxlen=HIST_LEN),
    )

    cmd, use_stdin = build_probe_cmd(target, remote_path, probe_mode, timeout, ctrl_dir)
    run_env = SAFE_ENV if target.destination is None else None
    try:
        if use_stdin:
            proc = subprocess.run(
                cmd,
                input=EMBEDDED_PROBE.encode("utf-8"),
                capture_output=True,
                timeout=timeout + 5,
                env=run_env,
            )
        else:
            proc = subprocess.run(
                cmd,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                timeout=timeout + 5,
                env=run_env,
            )
    except subprocess.TimeoutExpired:
        state.error = "SSH/probe timed out"
        state.last_updated = now
        return state
    except OSError as exc:
        state.error = sanitize(str(exc))
        state.last_updated = now
        return state

    raw_out = proc.stdout[:MAX_PROBE_BYTES].decode("utf-8", errors="replace")
    raw_err = proc.stderr[:8192].decode("utf-8", errors="replace")

    if proc.returncode != 0 and "===HOSTNAME===" not in raw_out:
        err_lines = (raw_err or raw_out).strip().splitlines()
        state.error = sanitize(err_lines[-1]) if err_lines else f"exit code {proc.returncode}"
        state.last_updated = now
        return state

    sec = split_sections(raw_out)
    state.last_updated = now
    state.hostname = sanitize(sec.get("HOSTNAME") or target.label)[:64]

    # iagon-helper --status
    helper_txt = sec.get("HELPER", "")
    low_h = helper_txt.lower()
    if "password is required" in low_h:
        state.helper_raw_err = "run with sudo (or configure NOPASSWD for --probe)"
    elif "command not found" in low_h:
        state.helper_raw_err = "iagon-helper not found"
    for line in helper_txt.splitlines():
        m = re.match(r"^(Node|Version|Data|Relay|Classic)\s+(.*)$", line.strip())
        if not m:
            continue
        key, val = m.group(1), sanitize(m.group(2).strip())
        if key == "Node":
            state.node_status = val
        elif key == "Version":
            state.version = val
        elif key == "Data":
            md = DATA_SUFFIX_RE.match(val)
            if md:
                state.data_dir = md.group(1).strip()
                state.data_desc = md.group(2).strip()
                state.offered_label, state.offered_bytes = parse_offered(state.data_desc)
            elif "," in val:
                d_dir, d_desc = val.split(",", 1)
                state.data_dir = d_dir.strip()
                state.data_desc = d_desc.strip()
                state.offered_label, state.offered_bytes = parse_offered(state.data_desc)
            else:
                state.data_dir = val
        elif key == "Relay":
            state.relay_status = val
            ms = re.search(r"since\s+([^,]+)", val, re.IGNORECASE)
            if ms:
                state.relay_since = ms.group(1).strip()
        elif key == "Classic":
            state.classic_info = val

    # systemd show
    sd: Dict[str, str] = {}
    for line in sec.get("SYSTEMD", "").splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            sd[k.strip()] = sanitize(v.strip())
    state.active_state = sd.get("ActiveState", "-")
    state.sub_state = sd.get("SubState", "-")
    state.main_pid = parse_int(sd.get("MainPID", "0")) or 0
    state.mem_current = parse_int(sd.get("MemoryCurrent", ""))
    state.mem_peak = parse_int(sd.get("MemoryPeak", ""))
    state.mem_swap = parse_int(sd.get("MemorySwapCurrent", ""))
    state.cpu_nsec = parse_int(sd.get("CPUUsageNSec", ""))
    state.started_at = sd.get("ActiveEnterTimestamp", "-") or "-"
    state.restarts = sd.get("NRestarts", "-")
    state.threads = parse_int(sd.get("TasksCurrent", ""))
    state.limit_nofile = parse_int(sd.get("LimitNOFILE", ""))

    # /proc/<pid>/status fallback for older systemd / cgroup v1
    pstat: Dict[str, int] = {}
    for line in sec.get("PROC_STATUS", "").splitlines():
        parts = line.split()
        if len(parts) >= 2:
            n = parse_int(parts[1])
            if n is not None:
                pstat[parts[0].rstrip(":")] = n
    if state.mem_current is None and "VmRSS" in pstat:
        state.mem_current = pstat["VmRSS"] * 1024
    if state.mem_peak is None and "VmHWM" in pstat:
        state.mem_peak = pstat["VmHWM"] * 1024
    if state.mem_swap is None and "VmSwap" in pstat:
        state.mem_swap = pstat["VmSwap"] * 1024
    if state.threads is None and "Threads" in pstat:
        state.threads = pstat["Threads"]

    # proc meta
    for line in sec.get("PROC_META", "").splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            if k == "etimes":
                state.uptime_sec = parse_int(v)
            elif k == "fds":
                state.open_fds = parse_int(v)

    # /proc/<pid>/io
    io_map: Dict[str, int] = {}
    for line in sec.get("PROC_IO", "").splitlines():
        if ":" in line:
            k, v = line.split(":", 1)
            n = parse_int(v)
            if n is not None:
                io_map[k.strip()] = n
    state.io_read_bytes = io_map.get("read_bytes")
    state.io_write_bytes = io_map.get("write_bytes")

    dt = (now - prev.last_updated) if (prev and prev.last_updated > 0 and not prev.error) else 0.0
    same_pid = bool(prev and prev.main_pid == state.main_pid and state.main_pid > 0)
    if dt > 0 and same_pid and prev:
        if state.cpu_nsec is not None and prev.cpu_nsec is not None:
            state.cpu_pct = max(0.0, ((state.cpu_nsec - prev.cpu_nsec) / 1e9) / dt * 100.0)
            state.cpu_hist.append(state.cpu_pct)
        if state.io_read_bytes is not None and prev.io_read_bytes is not None:
            state.io_read_rate = max(0.0, (state.io_read_bytes - prev.io_read_bytes) / dt)
        if state.io_write_bytes is not None and prev.io_write_bytes is not None:
            state.io_write_rate = max(0.0, (state.io_write_bytes - prev.io_write_bytes) / dt)

    # sockets & per-socket deltas
    sockets = parse_sockets(sec.get("SOCKETS", ""))
    cur_counters: Dict[Tuple[str, str], Tuple[int, int]] = {}
    rx_delta = 0
    tx_delta = 0
    rtts: List[float] = []
    for s in sockets:
        key = (s.local, s.peer)
        cur_counters[key] = (s.bytes_recv, s.bytes_sent)
        state.net_rx_total += s.bytes_recv
        state.net_tx_total += s.bytes_sent
        state.total_retrans += s.retrans_total
        if s.rtt_ms is not None:
            rtts.append(s.rtt_ms)
        if dt > 0 and prev:
            p_vals = prev.sock_counters.get(key)
            if p_vals is not None:
                drx = max(0, s.bytes_recv - p_vals[0])
                dtx = max(0, s.bytes_sent - p_vals[1])
            else:
                drx = s.bytes_recv
                dtx = s.bytes_sent
            s.rx_rate = drx / dt
            s.tx_rate = dtx / dt
            rx_delta += drx
            tx_delta += dtx
    state.sockets = sockets
    state.sock_counters = cur_counters
    if rtts:
        state.avg_rtt_ms = sum(rtts) / len(rtts)
    if dt > 0:
        state.net_rx_rate = rx_delta / dt
        state.net_tx_rate = tx_delta / dt
        state.rx_hist.append(state.net_rx_rate)
        state.tx_hist.append(state.net_tx_rate)
        state.dr_hist.append(state.io_read_rate)
        state.dw_hist.append(state.io_write_rate)

    # df -B1 --output=size,used,avail
    dparts = sec.get("DISK", "").split()
    if len(dparts) >= 3:
        state.fs_total = parse_int(dparts[0]) or 0
        state.fs_used = parse_int(dparts[1]) or 0
        state.fs_avail = parse_int(dparts[2]) or 0

    # tiered data usage (ZFS -> cached du -sbx -> timeout backoff / dedicated mount df)
    du_kv: Dict[str, str] = {}
    for line in sec.get("DATA_USAGE", "").splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            du_kv[k.strip()] = v.strip()
    state.data_is_mount = du_kv.get("is_mount") == "1"
    if du_kv.get("status") == "timeout":
        age = parse_int(du_kv.get("age", "0")) or 0
        ttl = parse_int(du_kv.get("ttl", "600")) or 600
        state.du_timeout_rem = max(0, ttl - age)
        if state.data_is_mount and state.fs_total > 0:
            state.iagon_used_bytes = state.fs_used
            state.du_src = "df"
    elif "bytes" in du_kv:
        state.iagon_used_bytes = parse_int(du_kv["bytes"])
        state.du_age_sec = parse_int(du_kv.get("age", ""))
        state.du_src = du_kv.get("src", "du")

    # current-run event counters
    rc_parts = sec.get("RUN_COUNTS", "").split()
    if len(rc_parts) == 3:
        state.run_errors = int(rc_parts[0]) if rc_parts[0].isdigit() else 0
        state.run_warns = int(rc_parts[1]) if rc_parts[1].isdigit() else 0
        state.run_drains = int(rc_parts[2]) if rc_parts[2].isdigit() else 0

    # journal metadata & slices
    j_up = sanitize(sec.get("JOURNAL_UP", ""))
    for field, attr in (("node", "node_id"), ("shards", "shards"), ("held", "held")):
        m = re.search(rf"\b{field}=([^\s]+)", j_up)
        if m:
            setattr(state, attr, m.group(1))

    j_inv = sec.get("JOURNAL_INV", "")
    j_all = sec.get("JOURNAL_ALL", "")
    state.journal_inv = [sanitize(ln) for ln in j_inv.splitlines()] if j_inv else []
    state.journal_all = [sanitize(ln) for ln in j_all.splitlines()] if j_all else []
    return state


def fmt_bytes(n: Optional[int], compact: bool = False, si: bool = False) -> str:
    if n is None:
        return "-"
    val = float(n)
    base = 1000.0 if si else 1024.0
    if si:
        units = ("B", "KB", "MB", "GB", "TB", "PB")
    else:
        units = ("B", "K", "M", "G", "T", "P") if compact else ("B", "KiB", "MiB", "GiB", "TiB", "PiB")
    for unit in units:
        if val < base or unit == units[-1]:
            if unit == "B":
                return f"{val:.0f}B" if compact else f"{val:.0f} B"
            return f"{val:.1f}{unit}" if compact else f"{val:.1f} {unit}"
        val /= base
    return f"{val:.1f}{units[-1]}"


def fmt_rate(bps: float, compact: bool = False) -> str:
    return f"{fmt_bytes(int(bps), compact=compact)}/s"


def fmt_duration(secs: Optional[int]) -> str:
    if secs is None:
        return "-"
    d, rem = divmod(max(0, secs), 86400)
    h, rem = divmod(rem, 3600)
    m, s = divmod(rem, 60)
    if d > 0:
        return f"{d}d {h:02d}h {m:02d}m"
    if h > 0:
        return f"{h}h {m:02d}m {s:02d}s"
    return f"{m}m {s:02d}s"


def fmt_cpu(nsec: Optional[int]) -> str:
    return "-" if nsec is None else fmt_duration(int(nsec // 1_000_000_000))


def short_version(v: str) -> str:
    m = re.search(r"node\s+([^\s,]+)", v)
    return m.group(1) if m else v[:8]


def short_relay(r: str) -> str:
    if r.lower().startswith("online"):
        return "online"
    return "-" if r == "-" else r[:10]


def make_bar(ratio: float, width: int, g: Dict[str, str]) -> str:
    width = max(4, width)
    clamped = max(0.0, min(1.0, ratio))
    filled = int(round(clamped * width))
    return g["bar_full"] * filled + g["bar_empty"] * (width - filled)


def make_spark_rows(values: Deque[float], width: int, height: int, g: Dict[str, str]) -> Tuple[List[str], float]:
    height = max(1, height)
    if width <= 0:
        return [""] * height, 0.0
    chars = g["spark"]
    scale = len(chars) - 1
    slice_vals = list(values)[-width:] if values else []
    peak = max(slice_vals) if slice_vals else 0.0
    pad_len = width - len(slice_vals)

    if peak <= 0.0:
        rows = [" " * width for _ in range(height - 1)]
        rows.append(chars[0] * width)
        return rows, 0.0

    rows: List[str] = []
    for r in range(height - 1, -1, -1):
        base_ch = chars[0] if r == 0 else " "
        row_chars = [base_ch] * pad_len
        for v in slice_vals:
            norm = (v / peak) * height
            cell = norm - r
            if cell >= 1.0:
                row_chars.append(chars[-1])
            elif cell <= 0.0:
                row_chars.append(base_ch)
            else:
                row_chars.append(chars[min(scale, int(round(cell * scale)))])
        rows.append("".join(row_chars))
    return rows, peak


def rtt_color(rtt: Optional[float], c: Dict[str, int]) -> int:
    if rtt is None:
        return c["dim"]
    if rtt < 120.0:
        return c["ok"]
    if rtt < 250.0:
        return c["warn"]
    return c["err"]


def format_du_note(st: NodeState) -> str:
    if st.du_src == "zfs":
        return "Usage via ZFS dataset metadata (instant)"
    if st.du_src == "df" and st.du_timeout_rem is not None:
        return f"du timed out; showing dedicated mount df (retry in {fmt_duration(st.du_timeout_rem)})"
    if st.du_timeout_rem is not None:
        return f"Data dir scan timed out (large tree; retry in {fmt_duration(st.du_timeout_rem)})"
    if st.du_age_sec is not None:
        return f"Data dir scan cached {st.du_age_sec}s ago (60s TTL)"
    return "Data dir scan unavailable"


def safe_addstr(win, y: int, x: int, text: str, attr: int = 0, max_w: Optional[int] = None) -> None:
    max_y, max_x = win.getmaxyx()
    if y < 0 or y >= max_y or x < 0 or x >= max_x or not text:
        return
    clean = sanitize(text)
    avail = max_x - x
    if max_w is not None:
        avail = min(avail, max_w)
    if y == max_y - 1 and x + avail >= max_x:
        avail = max_x - x - 1
    if avail <= 0:
        return
    try:
        win.addnstr(y, x, clean, avail, attr)
    except curses.error:
        pass


def draw_box(
    win,
    y: int,
    x: int,
    h: int,
    w: int,
    title: str,
    g: Dict[str, str],
    border_attr: int,
    title_attr: int,
    right_title: str = "",
    right_attr: Optional[int] = None,
) -> None:
    if h < 2 or w < 4:
        return
    inner = w - 2
    t_str = f" {title} " if title else ""
    r_str = f" {right_title} " if right_title else ""

    if len(t_str) + len(r_str) + 2 > inner:
        r_str = ""
    if len(t_str) + 2 > inner:
        t_str = t_str[: max(0, inner - 2)]

    safe_addstr(win, y, x, g["tl"] + g["h"] * inner + g["tr"], border_attr)
    if t_str:
        safe_addstr(win, y, x + 2, t_str, title_attr)
    if r_str:
        safe_addstr(win, y, x + w - 2 - len(r_str), r_str, right_attr if right_attr is not None else border_attr)

    for row in range(y + 1, y + h - 1):
        safe_addstr(win, row, x, g["v"], border_attr)
        safe_addstr(win, row, x + w - 1, g["v"], border_attr)

    safe_addstr(win, y + h - 1, x, g["bl"] + g["h"] * inner + g["br"], border_attr)


def draw_kv(win, y: int, x: int, w: int, label: str, value: str, lbl_attr: int, val_attr: int, lw: int = 13) -> None:
    if w <= 2:
        return
    safe_addstr(win, y, x, f"{label:<{lw}}", lbl_attr, max_w=min(lw, w))
    safe_addstr(win, y, x + lw, value, val_attr, max_w=w - lw)


def draw_footer(win, y: int, ox: int, frame_w: int, items: List[Tuple[str, str]], c: Dict[str, int]) -> None:
    cx = ox + 1
    limit = ox + frame_w - 1
    for key, desc in items:
        k_txt = f" {key} "
        d_txt = f" {desc}  "
        if cx + len(k_txt) >= limit:
            break
        safe_addstr(win, y, cx, k_txt, c["keycap"])
        cx += len(k_txt)
        if cx < limit:
            safe_addstr(win, y, cx, d_txt, c["dim"], max_w=limit - cx)
            cx += len(d_txt)


def draw_journal_line(win, y: int, x: int, w: int, line: str, redact: bool, colors: Dict[str, int]) -> None:
    m = re.match(r"^(\S+)\s+(\S+)\s+([^:]+:)\s*(.*)$", line)
    if not m:
        safe_addstr(win, y, x, redact_ids(line, redact), colors["dim"], max_w=w)
        return
    ts, _host, unit, msg = m.groups()
    ts_short = ts[5:19].replace("T", " ") if len(ts) >= 19 else ts
    cx = x
    rem = w

    part_ts = ts_short + "  "
    safe_addstr(win, y, cx, part_ts, colors["dim"], max_w=rem)
    cx += len(part_ts)
    rem -= len(part_ts)
    if rem <= 0:
        return

    msg_clean = re.sub(r"^time=\S+\s+", "", msg)
    msg_clean = re.sub(r"^level=(INFO|WARN|ERROR|DEBUG)\s+", "", msg_clean)
    msg_clean = redact_ids(msg_clean, redact)

    if "level=ERROR" in msg or "ERROR" in msg_clean or "Failed" in msg_clean:
        msg_attr, tag = colors["err"], "ERR  "
    elif "level=WARN" in msg or "WARN" in msg_clean:
        msg_attr, tag = colors["warn"], "WARN "
    elif "iagon-node up" in msg_clean or "Started Iagon" in msg_clean:
        msg_attr, tag = colors["ok"], "UP   "
    elif unit.startswith("systemd"):
        msg_attr, tag = colors["accent"], "SYS  "
    else:
        msg_attr, tag = colors["text"], "INFO "

    safe_addstr(win, y, cx, tag, msg_attr | curses.A_BOLD, max_w=rem)
    cx += len(tag)
    rem -= len(tag)
    if rem > 0:
        safe_addstr(win, y, cx, msg_clean, msg_attr, max_w=rem)


def draw_ui(
    stdscr,
    targets: List[HostTarget],
    states: Dict[str, NodeState],
    selected: int,
    interval: int,
    polling: bool,
    paused: bool,
    next_poll_at: float,
    spin_idx: int,
    log_scroll: int,
    warn_only: bool,
    show_all_logs: bool,
    redact: bool,
    max_width: int,
    g: Dict[str, str],
    c: Dict[str, int],
    force_redraw: bool = False,
) -> int:
    stdscr.erase()
    max_y, max_x = stdscr.getmaxyx()

    if max_y < 16 or max_x < 72:
        msg = f"Terminal too small ({max_x}x{max_y}). Resize to at least 72x16."
        safe_addstr(stdscr, max_y // 2, max(0, (max_x - len(msg)) // 2), msg, c["warn"])
        stdscr.noutrefresh()
        curses.doupdate()
        return 0

    frame_w = min(max_x, max_width) if max_width > 0 else max_x
    ox = (max_x - frame_w) // 2
    inner_w = frame_w - 4

    # Top bar
    online_cnt = sum(
        1 for t in targets
        if t.label in states and not states[t.label].error and states[t.label].relay_status.lower().startswith("online")
    )
    tot_rx = sum(s.net_rx_rate for s in states.values() if not s.error)
    tot_tx = sum(s.net_tx_rate for s in states.values() if not s.error)
    now_str = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    safe_addstr(stdscr, 0, ox, " " * frame_w, c["hdr"])
    left_hdr = f" {g['dot']} IAGON-TOP  {g['v']}  {online_cnt}/{len(targets)} online"
    if len(targets) > 1:
        left_hdr += f"  {g['v']}  {g['dn']} {fmt_rate(tot_rx, compact=True)}  {g['up']} {fmt_rate(tot_tx, compact=True)}"
    if redact:
        left_hdr += f"  {g['v']}  REDACTED"
    safe_addstr(stdscr, 0, ox, left_hdr, c["hdr"], max_w=frame_w)

    if paused:
        right_hdr = f" PAUSED  {g['v']}  {now_str} "
    elif polling:
        sp = g["spin"][spin_idx % len(g["spin"])]
        right_hdr = f" {sp} polling  {g['v']}  {interval}s  {g['v']}  {now_str} "
    else:
        rem_s = max(0.0, next_poll_at - time.monotonic())
        frac = 1.0 - min(1.0, rem_s / max(1, interval))
        tw = 8
        tf = int(round(frac * tw))
        tbar = g["tick_full"] * tf + g["tick_empty"] * (tw - tf)
        right_hdr = f" {interval}s {tbar}  {g['v']}  {now_str} "

    if frame_w - len(right_hdr) > len(left_hdr) + 1:
        safe_addstr(stdscr, 0, ox + frame_w - len(right_hdr), right_hdr, c["hdr"])

    # Footer bar
    draw_footer(
        stdscr,
        max_y - 1,
        ox,
        frame_w,
        [
            ("↑/↓", "Node"),
            ("a", "Logs:" + ("ALL" if show_all_logs else "RUN")),
            ("w", "Warn/Err" + ("*" if warn_only else "")),
            ("x", "Redact" + ("*" if redact else "")),
            ("PgUp/Dn", "Scroll"),
            ("End", "Live"),
            ("+/-", "Cadence"),
            ("p", "Resume" if paused else "Pause"),
            ("r", "Refresh"),
            ("q", "Quit"),
        ],
        c,
    )

    body_y = 1
    body_bottom = max_y - 1

    # 1. Fleet Overview table
    fleet_rows = min(max(1, len(targets)), 6)
    fleet_h = fleet_rows + 3
    draw_box(stdscr, body_y, ox, fleet_h, frame_w, "Fleet Overview", g, c["border"], c["title"])
    col_hdr = (
        f"   {'NODE':<10} {'STATE':<8} {'RELAY':<7} {'VER':<7} {'UPTIME':<11} "
        f"{'CPU%':>6} {'MEM':>8} {'FDS':>5} {'SOCK':>4} "
        f"{'NET RX':>9} {'NET TX':>9} {'DISK R':>9} {'DISK W':>9} {'RTT':>8}  {'OFFERED'}"
    )
    safe_addstr(stdscr, body_y + 1, ox + 2, col_hdr, c["dim"] | curses.A_BOLD, max_w=inner_w)

    start_idx = max(0, selected - fleet_rows + 1)
    for vis_i, idx in enumerate(range(start_idx, min(len(targets), start_idx + fleet_rows))):
        ry = body_y + 2 + vis_i
        t = targets[idx]
        disp_lbl = f"node-{idx + 1}" if redact else t.label
        st = states.get(t.label)
        is_sel = idx == selected
        ptr = g["ptr"] if is_sel else " "
        if st is None:
            dot, attr = g["hollow"], c["dim"]
            row_txt = f"{ptr} {dot} {disp_lbl:<10} loading..."
        elif st.error:
            dot, attr = g["dot"], c["err"]
            row_txt = f"{ptr} {dot} {disp_lbl:<10} ERROR    {redact_ids(st.error, redact)}"
        else:
            state_lbl = st.node_status if st.node_status != "-" else st.active_state
            relay_lbl = short_relay(st.relay_status)
            if state_lbl == "running" and relay_lbl == "online":
                dot, attr = g["dot"], c["ok"]
            elif state_lbl in ("failed", "inactive", "dead"):
                dot, attr = g["dot"], c["err"]
            else:
                dot, attr = g["dot"], c["warn"]

            fds_s = str(st.open_fds) if st.open_fds is not None else "-"
            rtt_s = f"{st.avg_rtt_ms:.1f}ms" if st.avg_rtt_ms is not None else "-"
            row_txt = (
                f"{ptr} {dot} {disp_lbl:<10} {state_lbl:<8} {relay_lbl:<7} "
                f"{short_version(st.version):<7} {fmt_duration(st.uptime_sec):<11} "
                f"{st.cpu_pct:>5.1f}% {fmt_bytes(st.mem_current, compact=True):>8} "
                f"{fds_s:>5} {len(st.sockets):>4} "
                f"{fmt_rate(st.net_rx_rate, compact=True):>9} {fmt_rate(st.net_tx_rate, compact=True):>9} "
                f"{fmt_rate(st.io_read_rate, compact=True):>9} {fmt_rate(st.io_write_rate, compact=True):>9} "
                f"{rtt_s:>8}  {st.offered_label}"
            )

        if is_sel:
            safe_addstr(stdscr, ry, ox + 2, " " * inner_w, c["sel"])
            safe_addstr(stdscr, ry, ox + 2, row_txt, c["sel"] | curses.A_BOLD, max_w=inner_w)
        else:
            safe_addstr(stdscr, ry, ox + 2, row_txt, attr, max_w=inner_w)

    cur_y = body_y + fleet_h
    sel_target = targets[selected]
    sel_disp = f"node-{selected + 1}" if redact else sel_target.label
    st = states.get(sel_target.label)

    if st is None or st.error:
        rem_h = max(3, body_bottom - cur_y)
        draw_box(stdscr, cur_y, ox, rem_h, frame_w, f"Node: {sel_disp}", g, c["border"], c["title"])
        msg = "Waiting for initial telemetry poll..." if st is None else f"Poll error: {redact_ids(st.error, redact)}"
        safe_addstr(stdscr, cur_y + 1, ox + 2, msg, c["dim"] if st is None else c["err"], max_w=inner_w)
        stdscr.noutrefresh()
        curses.doupdate()
        return 0

    # 2. At-a-glance KPI strip
    if max_y >= 34 and frame_w >= 102:
        kpi_h = 4
        is_online = st.node_status == "running" and st.relay_status.lower().startswith("online")
        vol_pct = f"{(st.fs_used / st.fs_total) * 100:.1f}% vol used" if st.fs_total else "-"
        rtt_sub = f"avg RTT {st.avg_rtt_ms:.1f} ms" if st.avg_rtt_ms is not None else "no RTT"
        if st.iagon_used_bytes is not None:
            suffix = " (df)" if st.du_src == "df" else ""
            off_sub = f"used {fmt_bytes(st.iagon_used_bytes, si=True)}{suffix}"
        else:
            off_sub = vol_pct
        cards = [
            (
                "STATUS",
                f"{g['dot']} {'ONLINE' if is_online else st.node_status.upper()}",
                f"since {st.relay_since}" if st.relay_since != "-" else st.active_state,
                c["ok"] if is_online else c["warn"],
            ),
            ("CPU", f"{st.cpu_pct:.1f}%", f"total {fmt_cpu(st.cpu_nsec)}", c["accent"] if st.cpu_pct < 70 else c["warn"]),
            ("MEMORY", fmt_bytes(st.mem_current), f"peak {fmt_bytes(st.mem_peak)}", c["accent"]),
            (
                "NETWORK",
                f"{g['dn']} {fmt_rate(st.net_rx_rate, compact=True)}  {g['up']} {fmt_rate(st.net_tx_rate, compact=True)}",
                f"{len(st.sockets)} sock  {g['v']}  {rtt_sub}",
                c["ok"],
            ),
            (
                "DISK I/O",
                f"R {fmt_rate(st.io_read_rate, compact=True)}  W {fmt_rate(st.io_write_rate, compact=True)}",
                f"tot {fmt_bytes(st.io_read_bytes, compact=True)} / {fmt_bytes(st.io_write_bytes, compact=True)}",
                c["warn"] if (st.io_read_rate + st.io_write_rate) > 0 else c["text"],
            ),
            ("OFFERED", st.offered_label, off_sub, c["title"]),
        ]
        base_w = frame_w // len(cards)
        cx = ox
        for ci, (ctitle, cval, csub, cattr) in enumerate(cards):
            cw = (ox + frame_w - cx) if ci == len(cards) - 1 else base_w
            draw_box(stdscr, cur_y, cx, kpi_h, cw, ctitle, g, c["border"], c["dim"] | curses.A_BOLD)
            safe_addstr(stdscr, cur_y + 1, cx + 2, cval, cattr | curses.A_BOLD, max_w=cw - 4)
            safe_addstr(stdscr, cur_y + 2, cx + 2, csub, c["dim"], max_w=cw - 4)
            cx += cw
        cur_y += kpi_h

    # 3. Middle 2-column telemetry grid (scales sparkline height on tall terminals)
    wide = frame_w >= 112
    sock_est = min(max(1, len(st.sockets)), 6) + 3
    extra_rows = (body_bottom - cur_y) - (17 + sock_est + 10)
    if extra_rows >= 8:
        spark_h = 3
    elif extra_rows >= 4:
        spark_h = 2
    else:
        spark_h = 1
    io_h = 2 + 4 * (1 + spark_h)
    top_row_h = 7
    full_grid_h = top_row_h + io_h

    if wide and (cur_y + full_grid_h + 7 < body_bottom):
        left_w = frame_w // 2
        right_w = frame_w - left_w
        rx = ox + left_w
        lw_in = left_w - 4
        rw_in = right_w - 4

        # Left Top: Node & Relay
        draw_box(
            stdscr, cur_y, ox, top_row_h, left_w,
            f"Node & Relay — {sel_disp}", g, c["border"], c["title"],
            right_title="redacted" if redact else st.hostname, right_attr=c["dim"],
        )
        draw_kv(stdscr, cur_y + 1, ox + 2, lw_in, "Node ID", redact_ids(st.node_id, redact), c["dim"], c["accent"] | curses.A_BOLD)
        draw_kv(stdscr, cur_y + 2, ox + 2, lw_in, "Classic V2", redact_ids(st.classic_info, redact), c["dim"], c["text"])
        draw_kv(
            stdscr, cur_y + 3, ox + 2, lw_in, "Relay", st.relay_status,
            c["dim"], c["ok"] if st.relay_status.lower().startswith("online") else c["warn"],
        )
        draw_kv(stdscr, cur_y + 4, ox + 2, lw_in, "Shards/Held", f"{st.shards} (at boot)   {g['v']}   held: {st.held}", c["dim"], c["text"])
        ev_str = f"{st.run_errors} err   {g['v']}   {st.run_warns} warn   {g['v']}   {st.run_drains} relay drains"
        ev_attr = c["err"] if st.run_errors > 0 else (c["warn"] if st.run_warns > 0 else c["ok"])
        draw_kv(stdscr, cur_y + 5, ox + 2, lw_in, "Run Events", ev_str, c["dim"], ev_attr)

        # Left Bottom: Compute & Service (CPU graph stretches to match I/O box)
        sy = cur_y + top_row_h
        svc_h = io_h
        svc_ok = st.active_state == "active" and st.sub_state == "running"
        draw_box(
            stdscr, sy, ox, svc_h, left_w,
            "Compute & Service", g, c["border"], c["title"],
            right_title=f"{st.active_state}/{st.sub_state}",
            right_attr=c["ok"] if svc_ok else c["err"],
        )
        draw_kv(stdscr, sy + 1, ox + 2, lw_in, "Version", st.version, c["dim"], c["text"])
        draw_kv(
            stdscr, sy + 2, ox + 2, lw_in, "Process",
            f"PID {st.main_pid}   {g['v']}   up {fmt_duration(st.uptime_sec)}   {g['v']}   restarts: {st.restarts}",
            c["dim"], c["text"],
        )
        draw_kv(stdscr, sy + 3, ox + 2, lw_in, "Started", st.started_at, c["dim"], c["text"])

        cpu_graph_h = max(1, svc_h - 9)
        cpu_rows, cpu_peak = make_spark_rows(st.cpu_hist, lw_in - 13, cpu_graph_h, g)
        draw_kv(
            stdscr, sy + 4, ox + 2, lw_in, "CPU Usage",
            f"{st.cpu_pct:.1f}%   (peak {cpu_peak:.1f}%   {g['v']}   total {fmt_cpu(st.cpu_nsec)})",
            c["dim"], c["accent"] | curses.A_BOLD,
        )
        for ri, rline in enumerate(cpu_rows):
            safe_addstr(stdscr, sy + 5 + ri, ox + 15, rline, c["accent"] if cpu_peak > 0 else c["dim"], max_w=lw_in - 13)

        my = sy + 5 + cpu_graph_h
        mem_txt = f"{fmt_bytes(st.mem_current)}  /  peak {fmt_bytes(st.mem_peak)}"
        draw_kv(stdscr, my, ox + 2, lw_in, "Memory", mem_txt, c["dim"], c["text"])
        if st.mem_current is not None and st.mem_peak and st.mem_peak > 0:
            mbw = lw_in - 13 - len(mem_txt) - 3
            if mbw >= 8:
                safe_addstr(stdscr, my, ox + 15 + len(mem_txt) + 3, make_bar(st.mem_current / st.mem_peak, mbw, g), c["accent"])

        thr_s = str(st.threads) if st.threads is not None else "-"
        fd_s = str(st.open_fds) if st.open_fds is not None else "-"
        lim_s = str(st.limit_nofile) if st.limit_nofile is not None else "-"
        draw_kv(stdscr, my + 1, ox + 2, lw_in, "Threads/FDs", f"{thr_s} threads   {g['v']}   {fd_s} / {lim_s} open FDs", c["dim"], c["text"])
        if st.helper_raw_err:
            draw_kv(stdscr, my + 2, ox + 2, lw_in, "Helper Note", st.helper_raw_err, c["warn"], c["warn"])
        else:
            draw_kv(stdscr, my + 2, ox + 2, lw_in, "Swap", fmt_bytes(st.mem_swap), c["dim"], c["dim"])

        # Right Top: Storage
        vol_ratio = (st.fs_used / st.fs_total) if st.fs_total > 0 else 0.0
        vol_col = c["err"] if vol_ratio > 0.90 else (c["warn"] if vol_ratio > 0.75 else c["ok"])
        draw_box(
            stdscr, cur_y, rx, top_row_h, right_w,
            "Storage (Iagon V3)", g, c["border"], c["title"],
            right_title=f"offering {st.offered_label}", right_attr=c["accent"],
        )
        draw_kv(stdscr, cur_y + 1, rx + 2, rw_in, "Data Path", st.data_dir, c["dim"], c["text"])
        if st.iagon_used_bytes is not None and st.offered_bytes > 0:
            off_ratio = st.iagon_used_bytes / st.offered_bytes
            src_tag = " [mount df]" if st.du_src == "df" else (" [zfs]" if st.du_src == "zfs" else "")
            iagon_txt = f"{fmt_bytes(st.iagon_used_bytes, si=True)}  /  {st.offered_label}  ({off_ratio * 100:.2f}%){src_tag}"
            draw_kv(stdscr, cur_y + 2, rx + 2, rw_in, "Iagon Data", iagon_txt, c["dim"], c["ok"])
            safe_addstr(stdscr, cur_y + 3, rx + 2, make_bar(off_ratio, rw_in, g), c["accent"], max_w=rw_in)
        else:
            draw_kv(stdscr, cur_y + 2, rx + 2, rw_in, "Iagon Data", st.data_desc or "-", c["dim"], c["accent"])
            safe_addstr(stdscr, cur_y + 3, rx + 2, make_bar(0.0, rw_in, g), c["dim"], max_w=rw_in)

        if st.fs_total > 0:
            v_lbl = f"Volume ({vol_ratio * 100:.1f}%)"
            v_sum = f"  {fmt_bytes(st.fs_used, compact=True)} / {fmt_bytes(st.fs_total, compact=True)} ({fmt_bytes(st.fs_avail, compact=True)} free)"
            v_bar_w = max(8, rw_in - 13 - len(v_sum))
            draw_kv(stdscr, cur_y + 4, rx + 2, rw_in, v_lbl, make_bar(vol_ratio, v_bar_w, g) + v_sum, c["dim"], vol_col)
        safe_addstr(stdscr, cur_y + 5, rx + 2, format_du_note(st), c["dim"], max_w=rw_in)

        # Right Bottom: Multi-row Process I/O & Sparklines
        iy = cur_y + top_row_h
        draw_box(
            stdscr, iy, rx, io_h, right_w,
            "Process I/O & Sparklines", g, c["border"], c["title"],
            right_title=f"{len(st.rx_hist)}/{HIST_LEN} samples", right_attr=c["dim"],
        )
        metrics = [
            ("NET RX", st.net_rx_rate, st.net_rx_total, st.rx_hist, c["ok"]),
            ("NET TX", st.net_tx_rate, st.net_tx_total, st.tx_hist, c["tx"]),
            ("DISK R", st.io_read_rate, st.io_read_bytes, st.dr_hist, c["accent"]),
            ("DISK W", st.io_write_rate, st.io_write_bytes, st.dw_hist, c["warn"]),
        ]
        stride = 1 + spark_h
        for mi, (mlbl, rate, total, hist, mattr) in enumerate(metrics):
            by = iy + 1 + mi * stride
            s_rows, peak = make_spark_rows(hist, rw_in, spark_h, g)
            hdr_l = f"{mlbl:<6}  {fmt_rate(rate):>11}"
            hdr_r = f"peak {fmt_rate(peak, compact=True)}  {g['v']}  total {fmt_bytes(total)}"
            safe_addstr(stdscr, by, rx + 2, hdr_l, mattr | curses.A_BOLD, max_w=rw_in)
            if rw_in - len(hdr_r) > len(hdr_l) + 1:
                safe_addstr(stdscr, by, rx + 2 + rw_in - len(hdr_r), hdr_r, c["dim"])
            for ri, rline in enumerate(s_rows):
                safe_addstr(stdscr, by + 1 + ri, rx + 2, rline, mattr if peak > 0 else c["dim"], max_w=rw_in)

        cur_y += full_grid_h
    else:
        comp_h = 8
        draw_box(stdscr, cur_y, ox, comp_h, frame_w, f"Node — {sel_disp}", g, c["border"], c["title"])
        draw_kv(stdscr, cur_y + 1, ox + 2, inner_w, "Node ID", redact_ids(st.node_id, redact), c["dim"], c["accent"])
        draw_kv(stdscr, cur_y + 2, ox + 2, inner_w, "Service", f"{st.active_state}/{st.sub_state} PID {st.main_pid} up {fmt_duration(st.uptime_sec)} | {st.version}", c["dim"], c["text"])
        draw_kv(stdscr, cur_y + 3, ox + 2, inner_w, "Compute", f"CPU {st.cpu_pct:.1f}% ({fmt_cpu(st.cpu_nsec)}) | Mem {fmt_bytes(st.mem_current)} / peak {fmt_bytes(st.mem_peak)}", c["dim"], c["text"])
        draw_kv(stdscr, cur_y + 4, ox + 2, inner_w, "Relay", f"{st.relay_status} | err:{st.run_errors} warn:{st.run_warns} drains:{st.run_drains}", c["dim"], c["ok"] if st.relay_status.lower().startswith("online") else c["warn"])
        draw_kv(stdscr, cur_y + 5, ox + 2, inner_w, "Storage", f"{st.data_dir} | offering {st.offered_label} | vol {fmt_bytes(st.fs_used)}/{fmt_bytes(st.fs_total)}", c["dim"], c["text"])
        draw_kv(stdscr, cur_y + 6, ox + 2, inner_w, "I/O Tot", f"Disk R {fmt_bytes(st.io_read_bytes)} W {fmt_bytes(st.io_write_bytes)} | Net RX {fmt_bytes(st.net_rx_total)} TX {fmt_bytes(st.net_tx_total)}", c["dim"], c["text"])
        cur_y += comp_h

    # 4. Active Relay Sockets box
    rem_after_grid = body_bottom - cur_y
    if rem_after_grid >= 6:
        sock_rows = min(max(1, len(st.sockets)), 6)
        sock_h = min(sock_rows + 3, rem_after_grid - 3) if rem_after_grid >= 9 else rem_after_grid
        ret_note = f"  {g['v']}  retrans {st.total_retrans}" if st.total_retrans > 0 else ""
        draw_box(
            stdscr, cur_y, ox, sock_h, frame_w,
            f"Active Relay Sockets ({len(st.sockets)})", g, c["border"], c["title"],
            right_title=f"RX {fmt_bytes(st.net_rx_total)}  {g['v']}  TX {fmt_bytes(st.net_tx_total)}{ret_note}",
            right_attr=c["warn"] if st.total_retrans > 0 else c["dim"],
        )
        shdr = (
            f"{'PROTO':<6} {'LOCAL ENDPOINT':<23}    {'PEER ENDPOINT':<23} "
            f"{'RX/s':>10} {'TX/s':>10} {'RX TOTAL':>11} {'TX TOTAL':>11} {'RTT':>9} {'CWND':>6} {'RETRANS':>8}"
        )
        safe_addstr(stdscr, cur_y + 1, ox + 2, shdr, c["dim"] | curses.A_BOLD, max_w=inner_w)
        if not st.sockets:
            safe_addstr(stdscr, cur_y + 2, ox + 2, "(no active sockets — or run with sudo)", c["dim"], max_w=inner_w)
        else:
            right_lim = ox + frame_w - 2
            for si, s in enumerate(st.sockets[: sock_h - 3]):
                sy = cur_y + 2 + si
                local_ep = redact_endpoint(s.local, redact)
                rtt_str = f"{s.rtt_ms:.1f} ms" if s.rtt_ms is not None else "-"
                cwnd_str = str(s.cwnd) if s.cwnd is not None else "-"
                base = (
                    f"{s.proto:<6} {local_ep:<23} {g['arrow']:<2} {s.peer:<23} "
                    f"{fmt_rate(s.rx_rate, compact=True):>10} {fmt_rate(s.tx_rate, compact=True):>10} "
                    f"{fmt_bytes(s.bytes_recv):>11} {fmt_bytes(s.bytes_sent):>11} "
                )
                safe_addstr(stdscr, sy, ox + 2, base, c["text"], max_w=inner_w)
                cx = ox + 2 + len(base)
                if cx < right_lim:
                    safe_addstr(stdscr, sy, cx, f"{rtt_str:>9} ", rtt_color(s.rtt_ms, c), max_w=right_lim - cx)
                    cx += 10
                if cx < right_lim:
                    safe_addstr(stdscr, sy, cx, f"{cwnd_str:>6} ", c["dim"], max_w=right_lim - cx)
                    cx += 7
                if cx < right_lim:
                    ret_attr = c["warn"] if s.retrans_total > 0 else c["dim"]
                    safe_addstr(stdscr, sy, cx, f"{s.retrans_total:>8}", ret_attr, max_w=right_lim - cx)
        cur_y += sock_h

    # 5. Scrollable Journal box
    clamped = 0
    log_h = body_bottom - cur_y
    if log_h >= 3:
        lines = st.journal_all if show_all_logs else st.journal_inv
        if warn_only:
            lines = [ln for ln in lines if any(tok in ln for tok in ("WARN", "ERROR", "Failed", "fail"))]
        avail_lines = log_h - 2
        max_scroll = max(0, len(lines) - avail_lines)
        clamped = max(0, min(log_scroll, max_scroll))
        tags = ["all history" if show_all_logs else "current run"]
        if warn_only:
            tags.append("WARN/ERR only")
        tags.append(f"scroll -{clamped}/{max_scroll}" if clamped > 0 else "live tail")
        draw_box(
            stdscr, cur_y, ox, log_h, frame_w,
            "Journal (iagon-node)", g, c["border"], c["title"],
            right_title=f"  {g['v']}  ".join(tags),
            right_attr=c["warn"] if (clamped > 0 or warn_only or show_all_logs) else c["dim"],
        )
        if not lines:
            msg = "(no matching entries — press 'a' for all history)" if not show_all_logs else "(no log entries)"
            safe_addstr(stdscr, cur_y + 1, ox + 2, msg, c["dim"], max_w=inner_w)
        else:
            end_i = len(lines) - clamped
            start_i = max(0, end_i - avail_lines)
            for li, ln in enumerate(lines[start_i:end_i]):
                draw_journal_line(stdscr, cur_y + 1 + li, ox + 2, inner_w, ln, redact, c)

    if force_redraw:
        stdscr.redrawwin()
    stdscr.noutrefresh()
    curses.doupdate()
    return clamped


def run_tui(
    stdscr,
    targets: List[HostTarget],
    remote_path: str,
    probe_mode: str,
    interval: int,
    timeout: int,
    glyph_mode: str,
    redact_init: bool,
    max_width: int,
) -> None:
    g = GLYPH_SETS[glyph_mode]
    curses.curs_set(0)
    stdscr.timeout(120)
    stdscr.keypad(True)

    c = {
        "hdr": curses.A_REVERSE | curses.A_BOLD,
        "keycap": curses.A_REVERSE | curses.A_BOLD,
        "border": curses.A_DIM,
        "title": curses.A_BOLD,
        "text": curses.A_NORMAL,
        "dim": curses.A_DIM,
        "ok": curses.A_NORMAL,
        "warn": curses.A_BOLD,
        "err": curses.A_BOLD,
        "accent": curses.A_NORMAL,
        "tx": curses.A_NORMAL,
        "sel": curses.A_REVERSE,
    }
    try:
        curses.start_color()
        curses.use_default_colors()
        curses.init_pair(2, curses.COLOR_GREEN, -1)
        curses.init_pair(3, curses.COLOR_YELLOW, -1)
        curses.init_pair(4, curses.COLOR_RED, -1)
        curses.init_pair(5, curses.COLOR_CYAN, -1)
        curses.init_pair(6, curses.COLOR_MAGENTA, -1)
        curses.init_pair(7, curses.COLOR_WHITE, -1)
        curses.init_pair(8, curses.COLOR_WHITE, curses.COLOR_BLUE)
        c.update({
            "hdr": curses.color_pair(8) | curses.A_BOLD,
            "keycap": curses.color_pair(8) | curses.A_BOLD,
            "border": curses.color_pair(7) | curses.A_DIM,
            "title": curses.color_pair(7) | curses.A_BOLD,
            "ok": curses.color_pair(2),
            "warn": curses.color_pair(3),
            "err": curses.color_pair(4),
            "accent": curses.color_pair(5),
            "tx": curses.color_pair(6),
            "sel": curses.color_pair(8),
        })
    except curses.error:
        pass

    ctrl_dir = tempfile.mkdtemp(prefix="iagon-top-")
    os.chmod(ctrl_dir, 0o700)

    lock = threading.Lock()
    shared = {
        "states": {},
        "polling": False,
        "paused": False,
        "interval": interval,
        "next_poll_at": time.monotonic(),
        "version": 0,
    }
    stop_event = threading.Event()
    wake_event = threading.Event()

    def worker() -> None:
        with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, len(targets))) as pool:
            next_tick = time.monotonic()
            while not stop_event.is_set():
                with lock:
                    is_paused = shared["paused"]
                if is_paused:
                    wake_event.wait(0.5)
                    wake_event.clear()
                    next_tick = time.monotonic()
                    continue

                with lock:
                    shared["polling"] = True
                    shared["version"] += 1
                    snapshot = dict(shared["states"])

                futs = {
                    pool.submit(poll_host, t, snapshot.get(t.label), remote_path, probe_mode, timeout, ctrl_dir): t
                    for t in targets
                }
                for fut in concurrent.futures.as_completed(futs):
                    t = futs[fut]
                    try:
                        res = fut.result()
                    except Exception as exc:
                        res = NodeState(label=t.label, last_updated=time.monotonic(), error=sanitize(str(exc)))
                    with lock:
                        shared["states"][t.label] = res
                        shared["version"] += 1

                now = time.monotonic()
                with lock:
                    cur_iv = shared["interval"]
                    next_tick += cur_iv
                    if next_tick <= now:
                        next_tick = now + cur_iv
                    shared["polling"] = False
                    shared["next_poll_at"] = next_tick
                    shared["version"] += 1

                wait_s = max(0.05, next_tick - now)
                if wake_event.wait(wait_s):
                    wake_event.clear()
                    next_tick = time.monotonic()

    thread = threading.Thread(target=worker, daemon=True)
    thread.start()

    selected = 0
    log_scroll = 0
    warn_only = False
    show_all_logs = False
    redact = redact_init
    last_ver = -1
    last_sec = -1
    spin_idx = 0
    dirty = True
    last_full_redraw = time.monotonic()

    try:
        while True:
            now_sec = int(time.time())
            with lock:
                ver = shared["version"]
                is_polling = shared["polling"]
                is_paused = shared["paused"]
                cur_iv = shared["interval"]
                next_poll_at = shared["next_poll_at"]
                snap = dict(shared["states"]) if (dirty or ver != last_ver or now_sec != last_sec or is_polling) else None

            if snap is not None:
                if is_polling:
                    spin_idx += 1
                now_mono = time.monotonic()
                force_redraw = (now_mono - last_full_redraw) >= 60.0
                log_scroll = draw_ui(
                    stdscr, targets, snap, selected, cur_iv,
                    is_polling, is_paused, next_poll_at, spin_idx,
                    log_scroll, warn_only, show_all_logs, redact, max_width, g, c,
                    force_redraw=force_redraw,
                )
                if force_redraw:
                    last_full_redraw = now_mono
                last_ver = ver
                last_sec = now_sec
                dirty = False

            ch = stdscr.getch()
            if ch == -1:
                continue
            elif ch == curses.KEY_RESIZE:
                stdscr.clear()
                dirty = True
            elif ch in (ord("q"), ord("Q")):
                break
            elif ch in (curses.KEY_UP, ord("k")):
                selected = (selected - 1) % len(targets)
                log_scroll = 0
                dirty = True
            elif ch in (curses.KEY_DOWN, ord("j")):
                selected = (selected + 1) % len(targets)
                log_scroll = 0
                dirty = True
            elif ch == curses.KEY_PPAGE:
                log_scroll += 10
                dirty = True
            elif ch == curses.KEY_NPAGE:
                log_scroll = max(0, log_scroll - 10)
                dirty = True
            elif ch == curses.KEY_HOME:
                log_scroll = 9999
                dirty = True
            elif ch == curses.KEY_END:
                log_scroll = 0
                dirty = True
            elif ch in (ord("+"), ord("=")):
                with lock:
                    shared["interval"] = min(60, shared["interval"] + 1)
                dirty = True
            elif ch in (ord("-"), ord("_")):
                with lock:
                    shared["interval"] = max(1, shared["interval"] - 1)
                dirty = True
            elif ch in (ord("a"), ord("A")):
                show_all_logs = not show_all_logs
                log_scroll = 0
                dirty = True
            elif ch in (ord("w"), ord("W")):
                warn_only = not warn_only
                log_scroll = 0
                dirty = True
            elif ch in (ord("x"), ord("X")):
                redact = not redact
                dirty = True
            elif ch in (ord("p"), ord("P")):
                with lock:
                    shared["paused"] = not shared["paused"]
                wake_event.set()
                dirty = True
            elif ch == 12:  # Ctrl+L: hard full-screen redraw
                stdscr.clearok(True)
                last_full_redraw = time.monotonic()
                dirty = True
            elif ch in (ord("r"), ord("R")):
                stdscr.clearok(True)
                last_full_redraw = time.monotonic()
                with lock:
                    shared["paused"] = False
                wake_event.set()
                dirty = True
    finally:
        stop_event.set()
        wake_event.set()
        close_ssh_masters(ctrl_dir)
        shutil.rmtree(ctrl_dir, ignore_errors=True)


def run_self_probe() -> int:
    os.umask(0o077)
    proc = subprocess.run(
        ["/bin/sh", "-s"],
        input=EMBEDDED_PROBE.encode("utf-8"),
        env=SAFE_ENV,
        check=False,
    )
    return proc.returncode


def main() -> int:
    # Strict standalone probe entry point (rejects all extra arguments).
    if "--probe" in sys.argv[1:]:
        if sys.argv[1:] != ["--probe"]:
            print("error: --probe cannot be combined with other arguments", file=sys.stderr)
            return 2
        return run_self_probe()

    locale.setlocale(locale.LC_ALL, "")
    parser = argparse.ArgumentParser(description="Hardened single-file Iagon V3 node fleet TUI monitor")
    parser.add_argument(
        "hosts",
        nargs="*",
        help="Optional SSH targets as [label=]user@host[:port]. Omit to monitor the local host.",
    )
    parser.add_argument("--probe", action="store_true", help="Print raw read-only telemetry once and exit (no other args allowed)")
    parser.add_argument("-i", "--interval", type=int, default=3, help="Refresh interval in seconds (default: 3)")
    parser.add_argument("-t", "--timeout", type=int, default=6, help="SSH connect timeout in seconds (default: 6)")
    parser.add_argument(
        "--probe-mode",
        choices=("inline", "installed", "forced"),
        default="inline",
        help="Remote mode: inline (default, zero remote install), installed (sudo -n <remote-path> --probe), or forced (authorized_keys command=)",
    )
    parser.add_argument(
        "--remote-path",
        default=DEFAULT_REMOTE_PATH,
        help=f"Remote script path for --probe-mode installed (default: {DEFAULT_REMOTE_PATH})",
    )
    parser.add_argument("--glyphs", choices=("unicode", "compat", "ascii"), default="unicode", help="Box/sparkline glyph set (default: unicode)")
    parser.add_argument("--ascii", action="store_true", help="Shorthand for --glyphs ascii")
    parser.add_argument("--redact", action="store_true", help="Mask Node IDs, hostnames, and local IPs")
    parser.add_argument("--max-width", type=int, default=0, help="Center UI at max columns; 0 = full width (default: 0)")
    args = parser.parse_args()

    if not ABS_PATH_RE.fullmatch(args.remote_path) or ".." in args.remote_path.split("/"):
        print(f"error: invalid --remote-path: {args.remote_path!r}", file=sys.stderr)
        return 2

    try:
        targets = [parse_host_spec(h) for h in args.hosts] if args.hosts else [HostTarget(label="local")]
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    glyph_mode = "ascii" if args.ascii else args.glyphs
    try:
        curses.wrapper(
            run_tui,
            targets,
            args.remote_path,
            args.probe_mode,
            max(1, args.interval),
            max(2, args.timeout),
            glyph_mode,
            args.redact,
            max(0, args.max_width),
        )
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
