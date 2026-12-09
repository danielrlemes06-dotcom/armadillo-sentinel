# Política de Segurança

## Finalidade do Projeto

Armadillo Sentinel é uma ferramenta **educacional e de demonstração** para análise de logs de autenticação SSH. Não é um produto de segurança hardening para produção.

## ⚠️ Não exponha o dashboard na internet

- O dashboard Streamlit **não tem autenticação nem autorização**.
- As portas 5432 (PostgreSQL) e 8501 (Streamlit) fazem bind apenas em `127.0.0.1` por padrão no `docker-compose.yml`.
- Para acesso remoto, use túnel SSH (`ssh -L 8501:localhost:8501 user@host`) ou VPN. **Não altere o bind para `0.0.0.0` sem adicionar autenticação forte.**

## Dados sensíveis

- O arquivo `.env` contém a senha do PostgreSQL. **Nunca commite `.env`** (está no `.gitignore`).
- Use senha forte no `.env` antes de subir em qualquer ambiente.
- Logs importados podem conter IPs e usernames reais — trate-os como dados sensíveis.
- O banco persiste no volume Docker `pgdata`. Não compartilhe o volume, dumps ou backups sem revisar o conteúdo.
- Para apagar os dados locais de forma definitiva: `docker compose down -v` (irreversível).

### Senhas capturadas pelo Cowrie

- O parser do Cowrie preserva a linha JSON original em `log_events.raw_line`, o que inclui a senha tentada pelo atacante.
- O dashboard e a exportação CSV **não exibem a senha em claro**: o relatório `top_senhas` mostra apenas uma máscara (`***`) e um fingerprint (`md5` truncado), embora agrupe pelo valor real.
- Quem tiver acesso ao PostgreSQL ainda consegue ler o valor bruto. Restrinja o acesso ao banco (bind em `127.0.0.1`) e trate dumps como material sensível.
- Senhas tentadas em um honeypot podem ser reutilizadas por atacantes em outros serviços; trate-as como credenciais potencialmente comprometidas e não as reaproveite.

## Reportar vulnerabilidades

Se encontrar um problema de segurança no código (ex.: injeção SQL, path traversal, exposição de dados), abra uma **issue no GitHub** com o rótulo `security` ou envie e-mail para o mantenedor via perfil do GitHub.

Não divulgue detalhes publicamente antes de uma correção estar disponível.

## Limitações conhecidas

- Alertas são recalculados sob demanda (`sentinel detect`); o campo **Calculado em** reflete a última execução, não a primeira detecção.
- Thresholds dos detectores são fixos no SQL (não configuráveis por env).
- Dashboard não tem controle de acesso — apenas localhost.
- O parser syslog cobre apenas parte das mensagens do sshd e não trata `message repeated N times`, virada de ano ou fusos diferentes de UTC.
- As dependências têm faixas de versão compatíveis, mas não há lockfile com hashes.