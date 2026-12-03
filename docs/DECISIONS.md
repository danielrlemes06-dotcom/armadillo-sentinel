# Decisões de Arquitetura

Documento curto com as 6 decisões principais do Armadillo Sentinel, cada uma com justificativa e alternativa descartada.

---

## 1. Detectores em SQL puro

**Decisão:** Os 4 detectores (brute_force, suspicious_ip, odd_hour, honeypot_intrusion) são implementados como queries SQL dentro de `src/armadillo_sentinel/detectors.py`, rodando direto no PostgreSQL.

**Por que:** Mantém a lógica de detecção próxima dos dados, evita transferir milhões de linhas para Python, aproveita índices e janelas do PostgreSQL, e torna os detectores auditáveis e versionáveis no próprio banco.

**Alternativa descartada:** Detectores em Python (Pandas/itertools). Exigiria carregar dados em memória, seria mais lento em volumes maiores e dificultaria manutenção das regras por quem conhece SQL.

---

## 2. Deduplicação por `md5(raw_line)`

**Decisão:** A tabela `log_events` tem índice único em `raw_line_hash` (md5 da linha original). Reimportar o mesmo arquivo não duplica eventos.

**Por que:** Garante idempotência simples e confiável sem precisar de chaves compostas complexas. O hash da linha crua captura exatamente o que veio do log.

**Alternativa descartada:** Chave única composta `(source_ip, timestamp, event_type, username)`. Frágil: variações de formatação no syslog (espaços, pid) criariam duplicatas.

---

## 3. `honeypot_login` em vez de `login_success` no Cowrie

**Decisão:** No parser do Cowrie (`cowrie.py`), logins aceitos pelo honeypot viram evento `honeypot_login`, não `login_success`.

**Por que:** Um "sucesso" no honeypot significa que o atacante acertou a senha — é sinal de comprometimento simulado, não acesso legítimo. Separar evita que o detector `odd_hour` alerte sobre horário do atacante e que o `suspicious_ip` considere o IP como "legítimo".

**Alternativa descartada:** Tratar como `login_success` genérico. Geraria falsos positivos em `odd_hour` e mascararia IPs suspeitos (que teriam um "sucesso").

---

## 4. Horários em UTC

**Decisão:** Todos os timestamps são armazenados e processados como UTC. O parser assume UTC; os detectores usam janelas UTC (ex.: odd_hour = 22h–6h UTC).

**Por que:** Logs SSH (syslog) não trazem fuso horário. Assumir UTC evita ambiguidade, funciona em servidores em qualquer fuso, e é o padrão de sistemas distribuídos.

**Alternativa descartada:** Converter para fuso local do servidor ou usar `TIMESTAMPTZ` com offset. Exigiria configuração extra, falharia em containers sem `/etc/localtime`, e criaria inconsistência entre deploys.

---

## 5. Schema `sentinel_test` isolado nos testes

**Decisão:** Testes de integração usam schema `sentinel_test` com `SET search_path TO sentinel_test, public` via patch em `conftest.py`. O schema real (`public`) fica intocado.

**Por que:** Permite rodar testes paralelos sem colisão, garante limpeza total entre testes (`TRUNCATE ... CASCADE` no schema de teste), e evita poluir dados de desenvolvimento.

**Alternativa descartada:** Banco de dados separado por teste (caro, lento) ou transações com rollback (não funciona com `TRUNCATE`/`DROP` em alguns casos, e detectores usam CTEs que escapam do rollback).

---

## 6. Portas em `127.0.0.1` (localhost-only)

**Decisão:** No `docker-compose.yml`, portas 5432 (PostgreSQL) e 8501 (Streamlit) fazem bind apenas em `127.0.0.1`.

**Por que:** O dashboard não tem autenticação; expor na rede local ou internet permitiria acesso não autorizado a métricas e alertas. Bind em localhost força túnel SSH/VPN para acesso remoto, que é a prática segura.

**Alternativa descartada:** Bind em `0.0.0.0` com autenticação no Streamlit. Adicionaria complexidade (gestão de usuários, senhas, sessões) fora do escopo do projeto educacional.