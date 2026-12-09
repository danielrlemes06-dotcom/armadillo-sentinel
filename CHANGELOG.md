# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/pt-BR/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/lang/pt-BR/).

## [0.2.0] - 2026-12-09

### Adicionado
- Eventos `Invalid user` passam a contar como falha nos detectores `brute_force` e `suspicious_ip` e nos relatórios
- Parser descarta `Invalid user` redundante quando existe `Failed password` correspondente em até 10 s, evitando dupla contagem
- Mascaramento de senhas capturadas pelo Cowrie no dashboard e no CSV (máscara + fingerprint; dados brutos permanecem em `log_events`)
- Testes de CLI, relatórios e dashboard (75 testes no total)
- Job `docker` no GitHub Actions: valida `docker compose config`, build da imagem, smoke test da CLI e escrita em `/app/reports`
- Disparo manual do workflow (`workflow_dispatch`)

### Corrigido
- CI: schema `public` inicializado a partir de `sql/schema.sql` antes do pytest, corrigindo o teste de isolamento de schema
- Docker: `/app/reports` criado com ownership do usuário `sentinel`, permitindo `sentinel report --csv` no container
- CLI: mensagens amigáveis (sem traceback) para arquivo inexistente, falha de conexão e erro de permissão
- Dashboard: coluna de alertas renomeada para **Calculado em**, deixando claro que os alertas são recalculados a cada `sentinel detect`

### Alterado
- Dependências com faixas de versão compatíveis (`pandas`, `psycopg2-binary`, `python-dotenv`, `streamlit`, `altair`)
- Documentação de limitações de formato de log, armazenamento de senhas e exportação CSV
- Versão do pacote atualizada para `0.2.0`

### Segurança
- Senhas do honeypot não são mais exibidas em claro no dashboard nem no CSV
- `SECURITY.md` documenta armazenamento bruto de senhas, volume `pgdata` e tratamento de dumps

## [0.1.0] - 2026-12-03

### Adicionado
- Importação idempotente de `auth.log` (syslog SSH) e `cowrie.json` (honeypot Cowrie) com deduplicação por `md5(raw_line)`
- 4 detectores rodando em SQL puro no PostgreSQL:
  - `brute_force`: falhas de login do mesmo IP em janela de 5 min (≥10 falhas)
  - `suspicious_ip`: IP com muitas falhas, vários usuários testados, zero logins bem-sucedidos (≥10 falhas)
  - `odd_hour`: login bem-sucedido entre 22h e 6h UTC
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