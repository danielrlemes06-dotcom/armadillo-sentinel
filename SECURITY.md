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

## Reportar vulnerabilidades

Se encontrar um problema de segurança no código (ex.: injeção SQL, path traversal, exposição de dados), abra uma **issue no GitHub** com o rótulo `security` ou envie e-mail para o mantenedor via perfil do GitHub.

Não divulgue detalhes publicamente antes de uma correção estar disponível.

## Limitações conhecidas

- Alertas são recalculados sob demanda (`sentinel detect`), não em tempo real.
- Thresholds dos detectores são fixos no SQL (não configuráveis por env).
- Dashboard não tem controle de acesso — apenas localhost.