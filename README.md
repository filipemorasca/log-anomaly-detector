# 📊 log-anomaly-detector

> **Analisa logs de SSH (`auth.log`) e HTTP (nginx `access.log`) com pandas para detectar padrões de ataque:** brute-force, varreduras (`scan`), enxames de 404s e user-agents suspeitos. Sem ML, sem SIEM — só pandas e regras pragmáticas.

[![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

---

## 🎯 Problema

Servidores expostos à internet recebem milhares de tentativas de SSH e centenas de varreduras HTTP por dia. **A maior parte vira ruído** — IPs reincidentes, bots de scan, scripts kiddies. Mas no meio desse ruído, **um padrão real de ataque** é fácil de perder se você só olha o tail do log.

Ferramentas profissionais (fail2ban, Wazuh, ELK) resolvem isso muito bem. Mas:
- **Custam memória/CPU** que VPS pequenos não têm
- **Demoram para configurar** se você só quer entender o que está acontecendo
- **Dificultam análise post-mortem** de um log antigo isolado

Este projeto resolve o cenário **"me dá um log, me diz o que tem de errado"** em segundos.

## 💡 Como funciona

```
                    ┌─────────────┐
   auth.log ───────▶│   Parser    │──┐
   access.log ─────▶│  (regex)    │  │
                    └─────────────┘  │
                                     ▼
                              ┌─────────────┐
                              │   pandas    │
                              │ DataFrame   │
                              └─────────────┘
                                     │
                                     ▼
            ┌────────────────────────┴────────────────────────┐
            ▼                ▼                 ▼               ▼
     ┌────────────┐   ┌────────────┐   ┌────────────┐  ┌────────────┐
     │ Brute      │   │ HTTP       │   │ Suspicious │  │ IP         │
     │ Force      │   │ Scan       │   │ User-Agent │  │ Reputation │
     └────────────┘   └────────────┘   └────────────┘  └────────────┘
```

Cada detector é uma função pura que recebe o DataFrame e retorna uma lista de findings.

### Detectores incluídos

| Detector | Lógica | Onde |
|----------|--------|------|
| `brute_force_ssh` | Mesmo IP com ≥ N tentativas falhas em janela de M minutos | `auth.log` |
| `http_scan` | Mesmo IP com ≥ N 404/403 em janela curta | `access.log` |
| `suspicious_user_agent` | UA matching de scanners conhecidos (nmap, nikto, sqlmap, masscan, etc.) | `access.log` |
| `high_volume_ip` | IPs no top 1% de volume de requisições | qualquer |

Todos os thresholds são configuráveis via CLI.

---

## 🚀 Quick start

```bash
git clone https://github.com/filipemorasca/log-anomaly-detector.git
cd log-anomaly-detector
pip install -e .

# Analisar log de SSH (sample incluso)
log-anomaly samples/auth.log --type ssh

# Analisar log de HTTP (sample incluso)
log-anomaly samples/access.log --type nginx

# Customizar threshold de brute-force (5 tentativas em 2 minutos)
log-anomaly samples/auth.log --type ssh --bruteforce-attempts 5 --bruteforce-window 2

# Output em CSV para análise externa
log-anomaly samples/auth.log --type ssh --output findings.csv
```

### Output de exemplo

```
📊 log-anomaly-detector
   Arquivo: samples/auth.log
   Tipo:    ssh
   Linhas analisadas: 1247
   Período: 2026-03-15 02:14 → 2026-03-15 18:30

🚨 Findings:

[BRUTE_FORCE_SSH]
  IP 203.0.113.42  →  127 tentativas em 4 minutos para usuário 'root'
  Primeira: 02:14:18  Última: 02:18:02

[BRUTE_FORCE_SSH]
  IP 198.51.100.7  →  42 tentativas em 8 minutos para múltiplos usuários
  Primeira: 14:02:11  Última: 14:10:33

[HIGH_VOLUME_IP]
  IP 203.0.113.42  →  127 requisições (99.2 percentil)
```

---

## 📂 Estrutura

```
log-anomaly-detector/
├── src/log_anomaly/
│   ├── __init__.py
│   ├── cli.py           # Entry point
│   ├── parsers.py       # Regex + pandas DataFrame para cada formato
│   └── detectors.py     # Lógica de detecção (funções puras)
├── tests/
│   └── test_parsers.py
├── samples/
│   ├── auth.log         # Log SSH com padrão de brute-force
│   └── access.log       # Log nginx com padrão de scan
├── pyproject.toml
└── README.md
```

---

## 🧪 Rodando testes

```bash
pip install -e ".[dev]"
pytest -v
```

---

## ⚙️ Como adicionar um novo detector

1. Edite `src/log_anomaly/detectors.py`
2. Adicione função: `def my_detector(df: pd.DataFrame, **kwargs) -> list[Finding]:`
3. Registre em `DETECTORS_FOR_TYPE` no topo do arquivo
4. Adicione testes em `tests/`

Detectores são funções puras de `(DataFrame, params) → list[Finding]`. Não há estado nem efeito colateral, o que torna o teste trivial.

---

## ⚠️ Limites conhecidos

- **Não substitui um SIEM.** Para produção, use Wazuh/ELK/Loki + Grafana.
- **Apenas formatos clássicos.** `auth.log` (rsyslog padrão) e `access.log` (nginx default combined). Logs JSON, journald binário, formatos custom não são suportados.
- **Não correlaciona entre fontes.** Cada arquivo é analisado isolado. Para correlação de auth + http, precisa rodar duas vezes e cruzar findings.

## 🎓 O que esse projeto demonstra

- **Pandas para análise de séries temporais** (rolling windows, groupby)
- **Regex pragmático** para formatos heterogêneos
- **CLI bem desenhado** (argparse + rich)
- **Mentalidade de blue team**: heurísticas simples, fáceis de explicar e auditar
- **Código modular**: detectores são funções puras, fáceis de estender e testar

---

## 🏷️ Topics sugeridos (configurar no GitHub)

`security` · `blue-team` · `log-analysis` · `python` · `pandas` · `siem` · `threat-detection` · `incident-response` · `devsecops` · `ssh-bruteforce` · `nginx`

## 📜 Licença

MIT — veja [LICENSE](LICENSE).
