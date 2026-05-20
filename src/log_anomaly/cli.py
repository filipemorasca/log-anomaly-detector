"""Entry point do CLI `log-anomaly`."""
from __future__ import annotations

import argparse
import sys
from dataclasses import asdict
from pathlib import Path

import pandas as pd
from rich.console import Console
from rich.table import Table

# Garantir UTF-8 no Windows (rich/emojis quebram em cp1252).
if sys.platform == "win32":
    try:
        sys.stdout.reconfigure(encoding="utf-8")
        sys.stderr.reconfigure(encoding="utf-8")
    except Exception:
        pass

from log_anomaly.detectors import (
    DETECTORS_FOR_TYPE,
    Finding,
    detect_brute_force_ssh,
    detect_high_volume_ip,
    detect_http_scan,
    detect_suspicious_user_agent,
)
from log_anomaly.parsers import parse_auth_log, parse_nginx_log


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="log-anomaly",
        description="Detecta padrões de ataque em logs SSH/nginx usando pandas.",
    )
    parser.add_argument("log_file", type=Path)
    parser.add_argument("--type", choices=["ssh", "nginx"], required=True)
    parser.add_argument("--bruteforce-attempts", type=int, default=10)
    parser.add_argument("--bruteforce-window", type=int, default=5,
                        help="Janela em minutos para detectar brute-force")
    parser.add_argument("--scan-404s", type=int, default=20)
    parser.add_argument("--scan-window", type=int, default=2)
    parser.add_argument("--volume-percentile", type=float, default=99.0)
    parser.add_argument("--output", type=Path, help="Salvar findings em CSV")
    args = parser.parse_args(argv)

    console = Console()

    if not args.log_file.exists():
        console.print(f"[red]Arquivo não encontrado:[/red] {args.log_file}")
        return 2

    df = _load(args.log_file, args.type, console)
    if df.empty:
        console.print("[yellow]Nenhuma linha válida encontrada no log.[/yellow]")
        return 0

    _print_header(console, args.log_file, args.type, df)

    findings = _run_detectors(df, args)

    if not findings:
        console.print("[green]✅ Nenhum padrão suspeito detectado.[/green]\n")
        return 0

    _print_findings(console, findings)

    if args.output:
        _save_findings_csv(findings, args.output)
        console.print(f"[dim]Findings salvos em {args.output}[/dim]\n")

    return 1 if findings else 0


def _load(path: Path, kind: str, console: Console) -> pd.DataFrame:
    if kind == "ssh":
        return parse_auth_log(path)
    if kind == "nginx":
        return parse_nginx_log(path)
    console.print(f"[red]Tipo desconhecido: {kind}[/red]")
    return pd.DataFrame()


def _run_detectors(df: pd.DataFrame, args: argparse.Namespace) -> list[Finding]:
    findings: list[Finding] = []
    if args.type == "ssh":
        findings.extend(detect_brute_force_ssh(
            df,
            min_attempts=args.bruteforce_attempts,
            window_minutes=args.bruteforce_window,
        ))
        findings.extend(detect_high_volume_ip(df, percentile=args.volume_percentile))
    elif args.type == "nginx":
        findings.extend(detect_http_scan(
            df,
            min_404s=args.scan_404s,
            window_minutes=args.scan_window,
        ))
        findings.extend(detect_suspicious_user_agent(df))
        findings.extend(detect_high_volume_ip(df, percentile=args.volume_percentile))
    return findings


def _print_header(console: Console, path: Path, kind: str, df: pd.DataFrame) -> None:
    console.print(f"\n📊 [bold]log-anomaly-detector[/bold]")
    console.print(f"   Arquivo: {path}")
    console.print(f"   Tipo:    {kind}")
    console.print(f"   Linhas analisadas: {len(df)}")
    if not df.empty:
        console.print(
            f"   Período: {df['timestamp'].min()} → {df['timestamp'].max()}"
        )
    console.print()


def _print_findings(console: Console, findings: list[Finding]) -> None:
    console.print(f"[red]🚨 {len(findings)} finding(s):[/red]\n")
    table = Table(show_lines=True)
    table.add_column("Tipo", style="red")
    table.add_column("IP", style="cyan")
    table.add_column("Descrição", style="white")
    table.add_column("De → Até", style="dim")
    for f in findings:
        table.add_row(
            f.kind,
            f.ip,
            f.description,
            f"{f.first_seen:%H:%M:%S} → {f.last_seen:%H:%M:%S}",
        )
    console.print(table)


def _save_findings_csv(findings: list[Finding], path: Path) -> None:
    df = pd.DataFrame([asdict(f) for f in findings])
    df.to_csv(path, index=False)


if __name__ == "__main__":
    sys.exit(main())
