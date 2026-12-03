# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/pt-BR/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/lang/pt-BR/).

## [0.1.0] - 2026-12-03

### Adicionado
- Importação idempotente de `auth.log` (syslog SSH) e `cowrie.json` (honeypot Cowrie) com deduplicação por `md5(raw_line)`
- 4 detectores rodando em SQL puro no PostgreSQL:
  - `brute_force`: falhas de login do mesmo IP em janela de 5 min (≥10 falhas)
  - `suspicious_ip`: IP com muitas falhas, vários usuários testados, zero logins bem-sucedidos (≥10 falhas)
  - `odd_hour`: login bem-sucedido fora do horário comercial UTC (22h–6h)
  - `honeypot_intrusion`: sessão Cowrie com `honeypot_login` e ≥1 comando executado
- Relatórios estatísticos com Pandas: top IPs, usuários mais visados, falhas por hora/dia, exportação CSV
- Dashboard web (Streamlit) com métricas, gráficos Altair (tema escuro, eixos começando em zero), tabelas coloridas por severidade (🔴🟡🟢)
- Docker Compose com healthchecks, usuário não-root, bind apenas em `127.0.0.1`
- CLI `sentinel` com subcomandos: `import`, `detect`, `alerts`, `report`, `demo`, `--version`
- Testes automatizados (61 testes) com isolamento de schema (`sentinel_test`) via `search_path`
- CI GitHub Actions com `ruff check .` + `pytest` em PostgreSQL 16

### Corrigido
- Timeout de conexão PostgreSQL (10s) para evitar travamento em CI
- Imports no topo dos arquivos (ruff E402) e ordenação isort
- Dockerfile com padrão de cache em 2 etapas para rebuilds rápidos de código
- Formatação percent em `scripts/gen_cowrie_sample.py` (UP031)

### Segurança
- `.env` não versionado; `.env.example` como modelo
- Banco (5432) e dashboard (8501) escutam apenas em `127.0.0.1`
- Container roda como usuário `sentinel` (não-root)
- Dados de exemplo são sintéticos (faixas RFC 5737)