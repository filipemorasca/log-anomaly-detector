"""Gera samples/auth.log e samples/access.log com padrões realistas.

Rode uma vez para gerar; depois mantenha os .log no repositório (não há
necessidade de rodar de novo). Mantido aqui para reprodutibilidade.
"""
from __future__ import annotations

import random
from datetime import datetime, timedelta, timezone
from pathlib import Path

OUT_DIR = Path(__file__).parent
SEED = 42
random.seed(SEED)


def _ts_auth(dt: datetime) -> str:
    return dt.strftime("%b %d %H:%M:%S")


def _ts_nginx(dt: datetime) -> str:
    return dt.strftime("%d/%b/%Y:%H:%M:%S +0000")


def gen_auth_log() -> str:
    lines: list[tuple[datetime, str]] = []
    base = datetime(2026, 3, 15, 2, 14, 0)
    host = "myhost"

    # Tráfego normal: 5 logins legítimos espalhados
    for i, ip in enumerate(["192.0.2.10", "192.0.2.20", "192.0.2.11", "192.0.2.12", "192.0.2.10"]):
        dt = base + timedelta(minutes=random.randint(0, 300))
        lines.append((dt, f"{_ts_auth(dt)} {host} sshd[{1000+i}]: Accepted password for ubuntu from {ip} port {50000+i} ssh2"))

    # Brute force #1: 203.0.113.42 — 25 tentativas em 2 minutos contra 'root'
    bad_ip = "203.0.113.42"
    start = base + timedelta(minutes=30)
    for i in range(25):
        dt = start + timedelta(seconds=i * 5)
        port = 5000 + i
        lines.append((dt, f"{_ts_auth(dt)} {host} sshd[{2000+i}]: Failed password for root from {bad_ip} port {port} ssh2"))

    # Brute force #2: 198.51.100.7 — 15 'Invalid user' contra usuários aleatórios em 3 min
    bad_ip2 = "198.51.100.7"
    start = base + timedelta(minutes=60)
    users = ["admin", "test", "git", "deploy", "oracle", "postgres", "mysql", "tomcat",
             "ubuntu", "ec2-user", "centos", "pi", "vagrant", "user", "guest"]
    for i, user in enumerate(users):
        dt = start + timedelta(seconds=i * 12)
        lines.append((dt, f"{_ts_auth(dt)} {host} sshd[{3000+i}]: Invalid user {user} from {bad_ip2} port {6000+i}"))

    # Brute force #3: 203.0.113.99 — espalhado em 1h, NÃO deve disparar
    spread_ip = "203.0.113.99"
    start = base + timedelta(hours=2)
    for i in range(8):
        dt = start + timedelta(minutes=i * 8)
        lines.append((dt, f"{_ts_auth(dt)} {host} sshd[{4000+i}]: Failed password for root from {spread_ip} port {7000+i} ssh2"))

    # Login legítimo isolado
    dt = base + timedelta(hours=4)
    lines.append((dt, f"{_ts_auth(dt)} {host} sshd[5500]: Accepted password for filipe from 192.0.2.30 port 50999 ssh2"))

    lines.sort(key=lambda x: x[0])
    return "\n".join(text for _, text in lines) + "\n"


def gen_access_log() -> str:
    lines: list[tuple[datetime, str]] = []
    base = datetime(2026, 3, 15, 2, 14, 0, tzinfo=timezone.utc)

    real_uas = [
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120.0",
        "Mozilla/5.0 (X11; Linux x86_64) Firefox/121.0",
        "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) Safari/605.1.15",
    ]

    # Tráfego normal de 15 requests
    for i in range(15):
        dt = base + timedelta(minutes=random.randint(0, 300), seconds=random.randint(0, 59))
        ip = f"192.0.2.{random.randint(10, 50)}"
        path = random.choice(["/", "/about", "/contact", "/blog/hello", "/images/logo.png", "/api/health"])
        status = 200
        ua = random.choice(real_uas)
        size = random.randint(200, 5000)
        lines.append((dt, f'{ip} - - [{_ts_nginx(dt)}] "GET {path} HTTP/1.1" {status} {size} "-" "{ua}"'))

    # Scan: 203.0.113.99 hitando 30 URLs em 90 segundos, gerando 404s
    bad_ip = "203.0.113.99"
    start = base + timedelta(minutes=45)
    scan_paths = [
        "/wp-admin", "/wp-login.php", "/admin", "/admin.php", "/login", "/phpmyadmin",
        "/.env", "/.git/config", "/config.php", "/backup.zip", "/backup.tar.gz",
        "/api/users", "/api/admin", "/api/v1/users", "/server-status", "/server-info",
        "/cgi-bin/test", "/cgi-bin/admin", "/manager/html", "/jenkins", "/owa",
        "/_admin", "/system", "/install", "/setup", "/wp-content", "/db.php",
        "/phpinfo.php", "/info.php", "/test.php", "/old.zip",
    ]
    for i, path in enumerate(scan_paths):
        dt = start + timedelta(seconds=i * 3)
        lines.append((dt, f'{bad_ip} - - [{_ts_nginx(dt)}] "GET {path} HTTP/1.1" 404 162 "-" "Mozilla/5.0 (compatible; sqlmap/1.5)"'))

    # nikto user-agent
    nikto_ip = "198.51.100.55"
    start = base + timedelta(minutes=120)
    for i in range(5):
        dt = start + timedelta(seconds=i * 10)
        lines.append((dt, f'{nikto_ip} - - [{_ts_nginx(dt)}] "GET /test{i} HTTP/1.1" 200 100 "-" "Mozilla/5.00 (Nikto/2.1.6) (Evasions:None) (Test:000{i})"'))

    # nmap user-agent
    nmap_ip = "198.51.100.60"
    dt = base + timedelta(minutes=180)
    lines.append((dt, f'{nmap_ip} - - [{_ts_nginx(dt)}] "GET / HTTP/1.0" 200 612 "-" "Mozilla/5.0 (compatible; Nmap Scripting Engine; https://nmap.org/book/nse.html)"'))

    # Mais tráfego normal
    for i in range(10):
        dt = base + timedelta(minutes=random.randint(180, 300), seconds=random.randint(0, 59))
        ip = f"192.0.2.{random.randint(10, 50)}"
        path = random.choice(["/", "/about", "/contact", "/api/health"])
        ua = random.choice(real_uas)
        lines.append((dt, f'{ip} - - [{_ts_nginx(dt)}] "GET {path} HTTP/1.1" 200 {random.randint(200, 5000)} "-" "{ua}"'))

    lines.sort(key=lambda x: x[0])
    return "\n".join(text for _, text in lines) + "\n"


def main() -> None:
    (OUT_DIR / "auth.log").write_text(gen_auth_log(), encoding="utf-8")
    (OUT_DIR / "access.log").write_text(gen_access_log(), encoding="utf-8")
    print(f"Gerado: {OUT_DIR / 'auth.log'}")
    print(f"Gerado: {OUT_DIR / 'access.log'}")


if __name__ == "__main__":
    main()
