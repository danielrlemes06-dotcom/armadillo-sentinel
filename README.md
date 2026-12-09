# Armadillo Sentinel

![tests](https://github.com/danielrlemes06-dotcom/armadillo-sentinel/actions/workflows/tests.yml/badge.svg)
![license](https://img.shields.io/badge/license-MIT-green.svg)
![python](https://img.shields.io/badge/python-3.10%2B-blue.svg)
![docker](https://img.shields.io/badge/docker-ready-blue.svg)
![postgres](https://img.shields.io/badge/postgresql-16-blue.svg)

Analisador de logs de autenticação SSH que detecta força bruta, IPs suspeitos, acessos em horário incomum e invasões em honeypot Cowrie. Dados em PostgreSQL, relatórios em Pandas, dashboard em Streamlit.

![Dashboard do Armadillo Sentinel](docs/img/dashboard.png)

> **Dados de exemplo são sintéticos**: gerados por script, usam IPs das faixas reservadas para documentação (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24). Não são logs reais.

[English version →](README.en.md)

---

## Por que existe

A maioria dos servidores expostos na internet recebe tentativas de login SSH automatizadas o tempo todo. Ferramentas como fail2ban bloqueiam, mas não dão visibilidade do que está acontecendo: quem atacou, quantas tentativas, quais usuários foram testados, se alguém entrou em horário estranho, ou o que um invasor fez dentro de um honeypot.

O Armadillo Sentinel preenche essa lacuna: importa logs, roda detectores em SQL puro, guarda alertas no banco e mostra tudo num dashboard. É leve, roda em Docker e o código cabe na cabeça.

---

## Funcionalidades

- **Importação idempotente** de `auth.log` (syslog SSH) e `cowrie.json` (honeypot Cowrie) — reimportar não duplica eventos
- **4 detectores** rodando direto no PostgreSQL: força bruta, IP suspeito, horário incomum, invasão no honeypot
- **Relatórios estatísticos** com Pandas: top IPs, usuários mais visados, falhas por hora/dia, exportação CSV
- **Dashboard web** (Streamlit) com métricas, gráficos e tabelas coloridas por severidade
- **Senhas do honeypot mascaradas** no dashboard e no CSV (máscara + fingerprint), mantendo os dados brutos no banco
- **Docker Compose** para subir banco + app com um comando
- **CLI** simples: `sentinel import`, `detect`, `alerts`, `report`, `demo`

---

## Como funciona

```mermaid
flowchart LR
    A[auth.log / cowrie.json] --> B[Parser]
    B --> C[(PostgreSQL: log_events)]
    C --> D[Detectores SQL]
    D --> E[(PostgreSQL: alerts)]
    E --> F[Relatórios Pandas]
    E --> G[Dashboard Streamlit]
    F --> H[CSV opcional]
```

---

## Detectores

| Alerta | Regra | Limiar | Severidade |
|--------|-------|--------|------------|
| `brute_force` | Falhas de login (inclui `Invalid user`) do mesmo IP em janela deslizante de 5 min | ≥ 10 falhas | `high` ≥ 20, `medium` 10–19 |
| `suspicious_ip` | IP com muitas falhas (inclui `Invalid user`), vários usuários testados, **zero** logins bem-sucedidos | ≥ 10 falhas | `high` ≥ 4 usuários distintos, `medium` < 4 |
| `odd_hour` | Login bem-sucedido entre 22h e 6h (UTC) | Qualquer sucesso | `medium` (fixo) |
| `honeypot_intrusion` | Sessão Cowrie com `honeypot_login` **e** ≥ 1 comando executado | ≥ 1 comando | `high` (fixo) |

> Os limiares estão no SQL dentro de `src/armadillo_sentinel/detectors.py`. Horários são tratados como UTC.
> `Invalid user` conta como falha quando não há um `Failed password` correspondente em até 10 s, evitando contar a mesma tentativa duas vezes.

---

## Início rápido

```bash
git clone https://github.com/danielrlemes06-dotcom/armadillo-sentinel.git
cd armadillo-sentinel
cp .env.example .env
# Edite .env e troque POSTGRES_PASSWORD por algo seguro
docker compose up -d --build
docker compose exec app sentinel demo
# Abra http://localhost:8501
```

O comando `sentinel demo` importa os dois arquivos de exemplo (`data/samples/auth.log` e `data/samples/cowrie.json`), roda os detectores e imprime um resumo. Deve mostrar **9 alertas** no total (2 brute_force, 4 suspicious_ip, 1 odd_hour, 2 honeypot_intrusion).

Para exportar os relatórios em CSV:

```bash
docker compose exec app sentinel report --csv
# os arquivos ficam em /app/reports dentro do container
docker compose cp app:/app/reports ./reports
```

### Solução de problemas

- **`password authentication failed for user "sentinel"`**: o volume do banco foi criado com outra senha do `.env`. Em ambiente de teste, rode `docker compose down -v` (apaga os dados do banco local) e suba de novo com `docker compose up -d --build`.
- **Erro de conexão com o Docker ("cannot connect")**: abra o Docker Desktop e espere o motor iniciar.

---

## Comandos do CLI

| Comando | Descrição |
|---------|-----------|
| `sentinel import <arquivo> [--year ANO]` | Importa log para o banco (deduplicado) |
| `sentinel detect` | Executa os 4 detectores e grava alertas |
| `sentinel alerts` | Lista alertas ordenados por severidade |
| `sentinel report [--csv]` | Mostra relatórios; `--csv` exporta para `reports/` (senhas do Cowrie mascaradas) |
| `sentinel demo` | Importa exemplos + roda detectores + resumo (idempotente) |
| `sentinel --version` | Mostra a versão do pacote |

---

## Logs do Cowrie

O Sentinel importa `cowrie.json` (um JSON por linha) do honeypot [Cowrie](https://github.com/cowrie/cowrie). O formato é detectado automaticamente pelo parser.

No Cowrie, um login "bem-sucedido" significa que o honeypot **aceitou a senha do atacante**. Por isso esse evento vira `honeypot_login` (não `login_success`), evitando que ele oculte IPs suspeitos ou gere alertas de horário incomum. O dashboard mostra: senhas mais tentadas (mascaradas), comandos mais executados e sessões dos atacantes.

As senhas brutas ficam em `log_events.raw_line` para análise, mas a interface e o CSV exibem apenas uma máscara (`***`) e um fingerprint (`md5` truncado), sem o valor em claro.

---

## Testes

```bash
# Só testes sem banco (rápidos)
pytest tests/test_parser.py tests/test_cowrie.py -q

# Todos (precisa do PostgreSQL rodando)
docker compose up -d db
pytest -q -rs
```

No GitHub Actions o PostgreSQL sobe via `services:`, o schema `public` é inicializado a partir de `sql/schema.sql` e todos os **75 testes** passam. O job `docker` valida o build da imagem, o smoke test da CLI (`sentinel --version`) e a escrita no diretório `/app/reports`.

---

## Estrutura

```text
src/armadillo_sentinel/
  cli.py              # CLI sentinel
  db.py               # Conexão PostgreSQL + insert deduplicado
  parser.py           # Parser syslog (auth.log)
  cowrie.py           # Parser JSON (cowrie.json)
  detectors.py        # 4 detectores em SQL
  reports.py          # Relatórios gerais (Pandas)
  cowrie_reports.py   # Relatórios Cowrie (Pandas)
  dashboard.py        # Dashboard Streamlit
sql/schema.sql        # Tabelas log_events, alerts, view cowrie_events
scripts/
  gen_sample_log.py   # Gera data/samples/auth.log
  gen_cowrie_sample.py # Gera data/samples/cowrie.json
data/samples/         # Logs de exemplo (sintéticos, versionados)
tests/                # 75 testes (parsers, detectores, relatórios, CLI, dashboard)
docs/
  img/                # dashboard.png
  DECISIONS.md        # Decisões de arquitetura (8 decisões)
Dockerfile
docker-compose.yml
pyproject.toml
CHANGELOG.md          # Histórico de versões (Keep a Changelog)
SECURITY.md           # Política de segurança
LICENSE               # Licença MIT
```

---

## Documentação adicional

- [CHANGELOG.md](CHANGELOG.md) — Histórico de versões
- [docs/DECISIONS.md](docs/DECISIONS.md) — Decisões de arquitetura (8 decisões com justificativa)
- [SECURITY.md](SECURITY.md) — Política de segurança e relato de vulnerabilidades

---

## Segurança

- O `.env` **não é versionado**; use `.env.example` como modelo e troque a senha
- Banco (5432) e dashboard (8501) escutam **apenas em `127.0.0.1`** — não exponha à internet
- Container da aplicação roda com **usuário não-root** (`sentinel`)
- Dados de exemplo são **sintéticos** (faixas de documentação RFC 5737)
- Senha padrão no `.env.example` é insegura — **troque antes de usar**
- Senhas capturadas pelo Cowrie ficam em `log_events.raw_line`; dashboard e CSV exibem apenas máscara + fingerprint
- Ao importar logs reais, trate o banco como dado sensível e não compartilhe o volume `pgdata`

---

## Limitações

**Formatos de log**

- O parser syslog cobre as linhas `Failed password`, `Accepted ...` e `Invalid user ...` do sshd; outras linhas (ex.: `Connection closed`, `Disconnected`, `session opened`, `message repeated N times`) são ignoradas
- Quando `Invalid user X` e `Failed password for invalid user X` aparecem em até 10 s, só a segunda linha é importada, para não contar a mesma tentativa duas vezes
- O syslog não traz o ano: o parser usa o ano atual (ou o valor de `--year`); a virada de ano (dez→jan) não é detectada automaticamente
- Os horários são tratados como UTC, sem conversão de fuso; normalize logs de outros fusos antes de importar
- O Cowrie é lido no formato JSON Lines; arquivos compactados ou rotacionados precisam ser descompactados antes

**Detecção e apresentação**

- Os limiares dos detectores (10 falhas, janela de 5 min, horário 22h–6h UTC) estão fixos no SQL
- O alerta `odd_hour` gera falsos positivos quando um admin legítimo acessa fora do horário
- O dashboard **não tem autenticação**: escuta só em `127.0.0.1`, não exponha à internet
- Alertas são recalculados a cada `sentinel detect` (delete + insert); o campo **Calculado em** reflete a última execução, não a primeira detecção
- `sentinel report --csv` grava em `/app/reports` dentro do container; use `docker compose cp` para copiar os arquivos
- As dependências têm faixas de versão compatíveis, mas não há lockfile com hashes; para reprodutibilidade estrita, gere um lockfile no seu ambiente

---

## Roadmap

- [x] Importação com deduplicação
- [x] Detectores e alertas
- [x] Relatórios e dashboard
- [x] Docker Compose
- [x] Testes automatizados (pytest)
- [x] Adaptador para logs JSON do Cowrie (honeypot SSH)
- [ ] Demo pública com dados fictícios
- [ ] API REST para integração com SIEM/SOAR
- [ ] Particionamento de `log_events` para retenção longa

---

## Autor e Licença

**Daniel Lemes** — [LinkedIn](https://www.linkedin.com/in/daniel-lemes-527814379)

Licença MIT — veja o arquivo [LICENSE](LICENSE).