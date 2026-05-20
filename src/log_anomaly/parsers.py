"""Parsers para auth.log (SSH) e nginx access.log (combined).

Cada parser devolve um `pandas.DataFrame` normalizado com pelo menos as
colunas: `timestamp`, `ip`. Colunas adicionais variam por tipo.
"""
from __future__ import annotations

import re
from datetime import datetime
from pathlib import Path

import pandas as pd


# ---------- auth.log (rsyslog SSH default) ----------
# Formato típico:
# Mar 15 02:14:18 host sshd[1234]: Failed password for root from 203.0.113.42 port 5544 ssh2
# Mar 15 02:14:20 host sshd[1234]: Accepted password for ubuntu from 198.51.100.7 port 5544 ssh2
# Mar 15 02:14:25 host sshd[1234]: Invalid user admin from 203.0.113.42 port 5544

_AUTH_PATTERN = re.compile(
    r"""
    ^(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+
    \S+\s+sshd(?:\[\d+\])?:\s+
    (?P<event>Failed\ password|Accepted\ password|Invalid\ user)\s+
    (?:for\s+(?:invalid\ user\s+)?)?
    (?P<user>\S+)?
    \s+from\s+(?P<ip>\d{1,3}(?:\.\d{1,3}){3})
    """,
    re.VERBOSE,
)


def parse_auth_log(path: Path | str, *, default_year: int | None = None) -> pd.DataFrame:
    """Parse auth.log style log.

    auth.log não inclui ano, então usamos `default_year` (ou ano atual).
    """
    path = Path(path)
    year = default_year or datetime.now().year

    rows: list[dict[str, object]] = []
    for raw in path.read_text(encoding="utf-8", errors="replace").splitlines():
        m = _AUTH_PATTERN.match(raw)
        if not m:
            continue
        ts_str = f"{year} {m.group('ts')}"
        try:
            ts = datetime.strptime(ts_str, "%Y %b %d %H:%M:%S")
        except ValueError:
            continue
        rows.append({
            "timestamp": ts,
            "event": _normalize_event(m.group("event")),
            "user": m.group("user") or "",
            "ip": m.group("ip"),
        })

    df = pd.DataFrame(rows, columns=["timestamp", "event", "user", "ip"])
    if not df.empty:
        df["timestamp"] = pd.to_datetime(df["timestamp"])
    return df


def _normalize_event(raw: str) -> str:
    mapping = {
        "Failed password": "failed_password",
        "Accepted password": "accepted_password",
        "Invalid user": "invalid_user",
    }
    return mapping.get(raw, "unknown")


# ---------- nginx access.log (combined format) ----------
# Formato típico:
# 203.0.113.42 - - [15/Mar/2026:02:14:18 +0000] "GET / HTTP/1.1" 200 612 "-" "Mozilla/5.0"
# 203.0.113.42 - - [15/Mar/2026:02:14:19 +0000] "GET /wp-admin HTTP/1.1" 404 162 "-" "nikto"

_NGINX_PATTERN = re.compile(
    r"""
    ^(?P<ip>\d{1,3}(?:\.\d{1,3}){3})\s+
    \S+\s+\S+\s+
    \[(?P<ts>[^\]]+)\]\s+
    "(?P<method>[A-Z]+)\s+(?P<path>[^"\s]+)\s+HTTP/[\d.]+"\s+
    (?P<status>\d{3})\s+
    (?P<size>\d+|-)\s+
    "(?P<referer>[^"]*)"\s+
    "(?P<user_agent>[^"]*)"
    """,
    re.VERBOSE,
)


def parse_nginx_log(path: Path | str) -> pd.DataFrame:
    path = Path(path)
    rows: list[dict[str, object]] = []
    for raw in path.read_text(encoding="utf-8", errors="replace").splitlines():
        m = _NGINX_PATTERN.match(raw)
        if not m:
            continue
        try:
            ts = datetime.strptime(m.group("ts"), "%d/%b/%Y:%H:%M:%S %z")
        except ValueError:
            continue
        rows.append({
            "timestamp": ts,
            "ip": m.group("ip"),
            "method": m.group("method"),
            "path": m.group("path"),
            "status": int(m.group("status")),
            "size": int(m.group("size")) if m.group("size") != "-" else 0,
            "user_agent": m.group("user_agent"),
        })

    df = pd.DataFrame(rows, columns=["timestamp", "ip", "method", "path", "status", "size", "user_agent"])
    if not df.empty:
        df["timestamp"] = pd.to_datetime(df["timestamp"], utc=True)
    return df
