from contextlib import closing

from .db import get_connection
from .reports import fetch_df

# Senhas capturadas pelo honeypot ficam em log_events.raw_line para analise,
# mas nao sao exibidas em claro no dashboard nem exportadas no CSV: agrupamos
# pela senha real e devolvemos apenas mascara + fingerprint.
QUERIES = {
    "top_senhas": """
        SELECT repeat('*', length(password)) AS senha_mascarada,
               left(md5(password), 10) AS fingerprint,
               count(*) AS tentativas,
               count(DISTINCT source_ip) AS ips_distintos
        FROM cowrie_events
        WHERE event_type IN ('login_failed', 'honeypot_login') AND password IS NOT NULL
        GROUP BY password
        ORDER BY tentativas DESC
        LIMIT 10
    """,
    "top_comandos": """
        SELECT command AS comando,
               count(*) AS execucoes,
               count(DISTINCT source_ip) AS ips_distintos
        FROM cowrie_events
        WHERE event_type = 'command' AND command IS NOT NULL
        GROUP BY command
        ORDER BY execucoes DESC
        LIMIT 10
    """,
    "sessoes": """
        SELECT host(source_ip) AS ip,
               session_id AS sessao,
               count(*) FILTER (WHERE event_type IN ('login_failed', 'honeypot_login')) AS tentativas,
               bool_or(event_type = 'honeypot_login') AS entrou,
               count(*) FILTER (WHERE event_type = 'command') AS comandos,
               min(event_time) AS inicio,
               max(event_time) AS fim
        FROM cowrie_events
        GROUP BY source_ip, session_id
        ORDER BY comandos DESC, tentativas DESC
        LIMIT 20
    """,
}

TITLES = {
    "top_senhas": "SENHAS MAIS TENTADAS (mascaradas)",
    "top_comandos": "COMANDOS MAIS EXECUTADOS",
    "sessoes": "SESSOES (as 20 com mais atividade)",
}


def build_cowrie_reports():
    reports = {}
    with closing(get_connection()) as conn, conn.cursor() as cur:
        cur.execute("SET TIME ZONE 'UTC'")
        for name, sql in QUERIES.items():
            reports[name] = fetch_df(cur, sql)
    return reports


def main():
    for name, df in build_cowrie_reports().items():
        print(f"\n=== {TITLES[name]} ===")
        print(df.to_string(index=False) if not df.empty else "(sem dados)")


if __name__ == "__main__":
    main()
