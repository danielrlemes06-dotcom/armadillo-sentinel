# Decisões de Arquitetura

Documento curto com as 8 decisões principais do Armadillo Sentinel, cada uma com justificativa e alternativa descartada.

---

## 1. Detectores em SQL puro

**Decisão:** Os 4 detectores (brute_force, suspicious_ip, odd_hour, honeypot_intrusion) são implementados como queries SQL dentro de `src/armadillo_sentinel/detectors.py`, rodando direto no PostgreSQL.

**Por que:** Mantém a lógica de detecção próxima dos dados, evita transferir milhões de linhas para Python, aproveita índices e janelas do PostgreSQL, e mantém as regras legíveis e versionadas em `detectors.py`.

**Alternativa descartada:** Detectores em Python (Pandas/itertools). Exigiria carregar dados em memória, seria mais lento em volumes maiores e dificultaria manutenção das regras por quem conhece SQL.

---

## 2. Deduplicação por `md5(raw_line)`

**Decisão:** A tabela `log_events` tem índice único em `(source, event_time, md5(raw_line))`, e a inserção usa `ON CONFLICT DO NOTHING`. Reimportar o mesmo arquivo não duplica eventos.

**Por que:** Garante idempotência simples: a linha crua identifica o evento, `source` separa as origens e o `md5` mantém o índice pequeno.

**Alternativa descartada:** Chave única composta `(source_ip, timestamp, event_type, username)`. Descartada porque dois eventos legítimos no mesmo segundo (mesmo IP, tipo e usuário) seriam tratados como duplicata e um deles se perderia.

---

## 3. `honeypot_login` em vez de `login_success` no Cowrie

**Decisão:** No parser do Cowrie (`cowrie.py`), logins aceitos pelo honeypot viram evento `honeypot_login`, não `login_success`.

**Por que:** Um "sucesso" no honeypot significa que o atacante acertou a senha — é sinal de comprometimento simulado, não acesso legítimo. Separar evita que o detector `odd_hour` alerte sobre horário do atacante e que o `suspicious_ip` considere o IP como "legítimo".

**Alternativa descartada:** Tratar como `login_success` genérico. Geraria falsos positivos em `odd_hour` e mascararia IPs suspeitos (que teriam um "sucesso").

---

## 4. Horários em UTC

**Decisão:** Todos os timestamps são armazenados e processados como UTC (coluna `TIMESTAMPTZ` e sessão do banco com `timezone=UTC`). O parser assume UTC; os detectores usam janelas UTC (ex.: odd_hour = 22h–6h UTC).

**Por que:** Logs SSH (syslog) não trazem fuso horário. Assumir UTC evita ambiguidade, funciona em servidores em qualquer fuso, e é o padrão de sistemas distribuídos.

**Alternativa descartada:** Converter para o fuso local do servidor ou inferir o fuso de cada log. Exigiria configuração extra, falharia em containers sem `/etc/localtime`, e criaria inconsistência entre deploys.

---

## 5. Schema `sentinel_test` isolado nos testes

**Decisão:** Os testes de integração rodam num schema próprio (`sentinel_test`), criado a partir de `sql/schema.sql` no início da sessão e removido no fim. O `conftest.py` aponta as conexões dos testes para ele (`search_path`), e o schema real (`public`) fica intocado.

**Por que:** Evita poluir os dados de desenvolvimento, testa o próprio `sql/schema.sql` e permite limpar o estado entre testes com `TRUNCATE`.

**Alternativa descartada:** Banco de dados separado por teste (lento) ou transações com rollback (os módulos abrem as próprias conexões, então o rollback de uma transação do teste não as alcançaria).

---

## 6. Portas em `127.0.0.1` (localhost-only)

**Decisão:** No `docker-compose.yml`, portas 5432 (PostgreSQL) e 8501 (Streamlit) fazem bind apenas em `127.0.0.1`.

**Por que:** O dashboard não tem autenticação; expor na rede local ou internet permitiria acesso não autorizado a métricas e alertas. Bind em localhost força túnel SSH/VPN para acesso remoto, que é a prática segura.

**Alternativa descartada:** Bind em `0.0.0.0` com autenticação no Streamlit. Adicionaria complexidade (gestão de usuários, senhas, sessões) fora do escopo do projeto educacional.

---

## 7. `Invalid user` conta como falha, com deduplicação temporal

**Decisão:** Eventos `invalid_user` são contabilizados como falha em `brute_force`, `suspicious_ip` e nos relatórios. Quando um `Invalid user X` e um `Failed password for invalid user X` do mesmo IP aparecem em até 10 segundos, o parser mantém apenas a linha de `Failed password`.

**Por que:** Muitos logs reais registram tentativas apenas como `Invalid user`, que antes eram ignoradas pela detecção. Ao mesmo tempo, o sshd costuma emitir as duas linhas para a mesma tentativa; sem deduplicar, o número de falhas dobraria e os limiares disparariam na metade do esforço real. A janela curta cobre o par de linhas sem esconder tentativas repetidas legítimas.

**Alternativa descartada:** Simplesmente adicionar `invalid_user` aos filtros SQL sem deduplicar. Geraria contagem dupla nos logs padrão do sshd e tornaria os limiares enganosos.

---

## 8. Senhas do honeypot mascaradas na apresentação

**Decisão:** O relatório `top_senhas` agrupa pelo valor real da senha, mas o dashboard e o CSV exibem apenas uma máscara (`***`) e um fingerprint (`md5` truncado). O valor bruto continua em `log_events.raw_line`.

**Por que:** Senhas capturadas por honeypot são credenciais potencialmente reutilizáveis. Exibi-las em uma demo ou exportação aumenta o risco de vazamento sem agregar valor analítico: contagem e origem ainda são visíveis, e o fingerprint permite correlacionar tentativas iguais. Quem realmente precisa do valor bruto pode consultar o banco com acesso controlado.

**Alternativa descartada:** Exibir a senha em claro por padrão. Simples, porém transforma uma ferramenta de demonstração em uma fonte de credenciais expostas em screenshots, issues e CSV compartilhados.