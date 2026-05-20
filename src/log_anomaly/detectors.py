"""Detectores de padrões de ataque.

Cada detector é uma função pura: recebe um DataFrame e devolve uma lista
de `Finding`. Sem estado, sem efeito colateral — fácil de testar e estender.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

import pandas as pd


@dataclass(frozen=True)
class Finding:
    kind: str
    ip: str
    description: str
    first_seen: datetime
    last_seen: datetime
    count: int
    extra: dict[str, Any] = field(default_factory=dict)


# ---------- SSH brute-force ----------

def detect_brute_force_ssh(
    df: pd.DataFrame,
    *,
    min_attempts: int = 10,
    window_minutes: int = 5,
) -> list[Finding]:
    """Mesmo IP com >= min_attempts falhas em janela de window_minutes."""
    if df.empty:
        return []

    failed = df[df["event"].isin(["failed_password", "invalid_user"])].copy()
    if failed.empty:
        return []

    findings: list[Finding] = []
    failed = failed.sort_values("timestamp")
    window = pd.Timedelta(minutes=window_minutes)

    for ip, group in failed.groupby("ip"):
        ts = group["timestamp"].reset_index(drop=True)
        # rolling: para cada timestamp, conta quantas falhas houve nas últimas X minutes
        for i in range(len(ts)):
            in_window = ts[(ts >= ts.iloc[i] - window) & (ts <= ts.iloc[i])]
            if len(in_window) >= min_attempts:
                findings.append(Finding(
                    kind="BRUTE_FORCE_SSH",
                    ip=str(ip),
                    description=(
                        f"{len(group)} tentativas falhas (pico de {len(in_window)} "
                        f"em janela de {window_minutes} min)"
                    ),
                    first_seen=group["timestamp"].min().to_pydatetime(),
                    last_seen=group["timestamp"].max().to_pydatetime(),
                    count=int(len(group)),
                    extra={"users_tried": sorted(set(group["user"].tolist()))[:10]},
                ))
                break  # 1 finding por IP é suficiente

    return findings


# ---------- HTTP scan (varredura de URLs) ----------

def detect_http_scan(
    df: pd.DataFrame,
    *,
    min_404s: int = 20,
    window_minutes: int = 2,
) -> list[Finding]:
    """Mesmo IP com >= min_404s respostas 4xx em janela curta."""
    if df.empty:
        return []

    errors = df[df["status"].isin([401, 403, 404])].copy()
    if errors.empty:
        return []

    findings: list[Finding] = []
    window = pd.Timedelta(minutes=window_minutes)

    for ip, group in errors.groupby("ip"):
        ts = group["timestamp"].sort_values().reset_index(drop=True)
        for i in range(len(ts)):
            in_window = ts[(ts >= ts.iloc[i] - window) & (ts <= ts.iloc[i])]
            if len(in_window) >= min_404s:
                findings.append(Finding(
                    kind="HTTP_SCAN",
                    ip=str(ip),
                    description=(
                        f"{len(group)} respostas de erro (pico de {len(in_window)} "
                        f"em janela de {window_minutes} min)"
                    ),
                    first_seen=group["timestamp"].min().to_pydatetime(),
                    last_seen=group["timestamp"].max().to_pydatetime(),
                    count=int(len(group)),
                    extra={"sample_paths": group["path"].head(5).tolist()},
                ))
                break

    return findings


# ---------- Suspicious user-agent ----------

_SCANNER_UA_PATTERN = re.compile(
    r"(?:nmap|nikto|sqlmap|masscan|zgrab|gobuster|dirbuster|wpscan|fuzz|nuclei|whatweb)",
    re.IGNORECASE,
)


def detect_suspicious_user_agent(df: pd.DataFrame) -> list[Finding]:
    """Detecta User-Agents conhecidos de scanners ofensivos."""
    if df.empty or "user_agent" not in df.columns:
        return []

    mask = df["user_agent"].fillna("").str.contains(_SCANNER_UA_PATTERN, na=False)
    matched = df[mask]
    if matched.empty:
        return []

    findings: list[Finding] = []
    for ip, group in matched.groupby("ip"):
        uas = group["user_agent"].unique().tolist()
        findings.append(Finding(
            kind="SUSPICIOUS_USER_AGENT",
            ip=str(ip),
            description=f"User-Agent de scanner detectado: {uas[0][:80]}",
            first_seen=group["timestamp"].min().to_pydatetime(),
            last_seen=group["timestamp"].max().to_pydatetime(),
            count=int(len(group)),
            extra={"user_agents": uas[:5]},
        ))
    return findings


# ---------- High-volume IPs (top 1%) ----------

def detect_high_volume_ip(df: pd.DataFrame, *, percentile: float = 99.0) -> list[Finding]:
    """IPs no top (1 - percentile/100) de volume de requisições."""
    if df.empty:
        return []

    counts = df.groupby("ip").size()
    if counts.empty:
        return []

    threshold = counts.quantile(percentile / 100)
    suspects = counts[counts >= max(threshold, 10)]

    findings: list[Finding] = []
    for ip, count in suspects.items():
        group = df[df["ip"] == ip]
        findings.append(Finding(
            kind="HIGH_VOLUME_IP",
            ip=str(ip),
            description=f"{int(count)} requisições (>= percentil {percentile})",
            first_seen=group["timestamp"].min().to_pydatetime(),
            last_seen=group["timestamp"].max().to_pydatetime(),
            count=int(count),
        ))
    return findings


DETECTORS_FOR_TYPE: dict[str, list[Any]] = {
    "ssh": [detect_brute_force_ssh, detect_high_volume_ip],
    "nginx": [detect_http_scan, detect_suspicious_user_agent, detect_high_volume_ip],
}
