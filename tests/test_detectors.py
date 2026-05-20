"""Testes para os detectores."""
from __future__ import annotations

import pandas as pd

from log_anomaly.detectors import (
    detect_brute_force_ssh,
    detect_high_volume_ip,
    detect_http_scan,
    detect_suspicious_user_agent,
)


def _ssh_df(rows):
    df = pd.DataFrame(rows, columns=["timestamp", "event", "user", "ip"])
    df["timestamp"] = pd.to_datetime(df["timestamp"])
    return df


def test_brute_force_triggers_on_threshold():
    base = "2026-03-15 02:14:00"
    rows = []
    for i in range(10):
        rows.append((f"2026-03-15 02:14:{i:02d}", "failed_password", "root", "1.1.1.1"))
    df = _ssh_df(rows)

    findings = detect_brute_force_ssh(df, min_attempts=10, window_minutes=5)
    assert len(findings) == 1
    assert findings[0].ip == "1.1.1.1"
    assert findings[0].kind == "BRUTE_FORCE_SSH"


def test_brute_force_ignores_under_threshold():
    rows = [(f"2026-03-15 02:14:{i:02d}", "failed_password", "root", "1.1.1.1") for i in range(5)]
    df = _ssh_df(rows)

    findings = detect_brute_force_ssh(df, min_attempts=10, window_minutes=5)
    assert findings == []


def test_brute_force_window_respected():
    # 10 tentativas mas espalhadas em 1 hora — não deve disparar com janela de 5 min
    rows = [
        (f"2026-03-15 02:{i:02d}:00", "failed_password", "root", "1.1.1.1")
        for i in range(0, 60, 6)
    ]
    df = _ssh_df(rows)
    findings = detect_brute_force_ssh(df, min_attempts=10, window_minutes=5)
    assert findings == []


def test_http_scan_triggers_on_many_404s():
    rows = [{
        "timestamp": pd.Timestamp(f"2026-03-15 02:14:{i:02d}", tz="UTC"),
        "ip": "2.2.2.2",
        "method": "GET",
        "path": f"/admin{i}",
        "status": 404,
        "size": 162,
        "user_agent": "x",
    } for i in range(20)]
    df = pd.DataFrame(rows)

    findings = detect_http_scan(df, min_404s=20, window_minutes=2)
    assert len(findings) == 1
    assert findings[0].kind == "HTTP_SCAN"


def test_suspicious_user_agent_detects_known_scanners():
    rows = [
        {"timestamp": pd.Timestamp("2026-03-15", tz="UTC"), "ip": "3.3.3.3",
         "method": "GET", "path": "/", "status": 200, "size": 100, "user_agent": "Mozilla/5.0 (nmap)"},
        {"timestamp": pd.Timestamp("2026-03-15", tz="UTC"), "ip": "4.4.4.4",
         "method": "GET", "path": "/", "status": 200, "size": 100, "user_agent": "Mozilla/5.0"},
        {"timestamp": pd.Timestamp("2026-03-15", tz="UTC"), "ip": "3.3.3.3",
         "method": "GET", "path": "/", "status": 200, "size": 100, "user_agent": "sqlmap/1.5"},
    ]
    df = pd.DataFrame(rows)
    findings = detect_suspicious_user_agent(df)
    assert len(findings) == 1
    assert findings[0].ip == "3.3.3.3"


def test_high_volume_ip_uses_percentile():
    rows = []
    # 9 IPs com 1 request cada, 1 IP com 100 requests
    for i in range(9):
        rows.append({"timestamp": pd.Timestamp("2026-03-15", tz="UTC"), "ip": f"10.0.0.{i}"})
    for _ in range(100):
        rows.append({"timestamp": pd.Timestamp("2026-03-15", tz="UTC"), "ip": "10.0.0.99"})
    df = pd.DataFrame(rows)
    findings = detect_high_volume_ip(df, percentile=90.0)
    assert any(f.ip == "10.0.0.99" for f in findings)


def test_detectors_handle_empty_dataframe():
    empty = pd.DataFrame(columns=["timestamp", "event", "user", "ip"])
    assert detect_brute_force_ssh(empty) == []
    assert detect_http_scan(empty) == []
    assert detect_high_volume_ip(empty) == []
    assert detect_suspicious_user_agent(empty) == []
