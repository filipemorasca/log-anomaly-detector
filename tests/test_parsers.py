"""Testes para os parsers de auth.log e nginx access.log."""
from __future__ import annotations

from pathlib import Path

import pandas as pd

from log_anomaly.parsers import parse_auth_log, parse_nginx_log


def test_parse_auth_log_basic(tmp_path: Path):
    content = (
        "Mar 15 02:14:18 host sshd[1234]: Failed password for root from 203.0.113.42 port 5544 ssh2\n"
        "Mar 15 02:14:19 host sshd[1234]: Failed password for root from 203.0.113.42 port 5545 ssh2\n"
        "Mar 15 02:15:01 host sshd[1234]: Accepted password for ubuntu from 198.51.100.7 port 5544 ssh2\n"
        "Mar 15 02:15:30 host sshd[1234]: Invalid user admin from 203.0.113.42 port 5546\n"
    )
    f = tmp_path / "auth.log"
    f.write_text(content)

    df = parse_auth_log(f, default_year=2026)
    assert len(df) == 4
    assert set(df.columns) == {"timestamp", "event", "user", "ip"}
    assert df["ip"].iloc[0] == "203.0.113.42"
    assert df["event"].iloc[0] == "failed_password"
    assert df["event"].iloc[2] == "accepted_password"
    assert df["event"].iloc[3] == "invalid_user"


def test_parse_auth_log_skips_malformed(tmp_path: Path):
    content = (
        "Mar 15 02:14:18 host sshd[1234]: Failed password for root from 203.0.113.42 port 5544 ssh2\n"
        "GARBAGE LINE\n"
        "Mar 15 02:14:19 host CRON[5678]: pam_unix(cron:session): session opened\n"
    )
    f = tmp_path / "auth.log"
    f.write_text(content)

    df = parse_auth_log(f, default_year=2026)
    assert len(df) == 1  # só a primeira linha bate o padrão SSH


def test_parse_nginx_log_basic(tmp_path: Path):
    content = (
        '203.0.113.42 - - [15/Mar/2026:02:14:18 +0000] "GET / HTTP/1.1" 200 612 "-" "Mozilla/5.0"\n'
        '203.0.113.42 - - [15/Mar/2026:02:14:19 +0000] "GET /wp-admin HTTP/1.1" 404 162 "-" "nikto/2.1"\n'
        '198.51.100.7 - - [15/Mar/2026:02:15:00 +0000] "POST /api/login HTTP/1.1" 401 100 "-" "curl/7.81"\n'
    )
    f = tmp_path / "access.log"
    f.write_text(content)

    df = parse_nginx_log(f)
    assert len(df) == 3
    assert df["status"].iloc[0] == 200
    assert df["status"].iloc[1] == 404
    assert df["status"].iloc[2] == 401
    assert df["user_agent"].iloc[1] == "nikto/2.1"
    assert df["path"].iloc[1] == "/wp-admin"


def test_parse_nginx_log_empty_returns_empty_df(tmp_path: Path):
    f = tmp_path / "empty.log"
    f.write_text("")
    df = parse_nginx_log(f)
    assert df.empty
    assert list(df.columns) == ["timestamp", "ip", "method", "path", "status", "size", "user_agent"]
