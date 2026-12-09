from .db import get_connection


def _insert_alert(cur, alert_type, ip, severity, description):
    cur.execute(
        """
        INSERT INTO alerts (alert_type, source_ip, severity, description)
        VALUES (%s, %s, %s, %s)
        """,
        (alert_type, ip, severity, description),
    )


def detect_brute_force(cur):
    sql = """
        WITH attempts AS (
            SELECT
                source_ip,
                event_time,
                COUNT(*) OVER (
                    PARTITION BY source_ip
                    ORDER BY event_time
                    RANGE BETWEEN INTERVAL '5 minutes' PRECEDING
                    AND CURRENT ROW
                ) AS failures
            FROM log_events
            WHERE event_type IN ('login_failed', 'invalid_user')
              AND source_ip IS NOT NULL
        )
        SELECT source_ip, MAX(failures)
        FROM attempts
        GROUP BY source_ip
        HAVING MAX(failures) >= 10;
    """

    cur.execute(sql)
    results = cur.fetchall()

    for ip, failures in results:
        severity = "high" if failures >= 20 else "medium"
        description = (
            f"{failures} tentativas de login em uma janela de "
            f"5 minutos. Poss\u00edvel ataque de for\u00e7a bruta."
        )
        _insert_alert(cur, "brute_force", ip, severity, description)

    return len(results)


def detect_suspicious_ips(cur):
    sql = """
        SELECT
            source_ip,
            COUNT(*) AS failures,
            COUNT(DISTINCT username) AS usernames
        FROM log_events
        WHERE event_type IN ('login_failed', 'invalid_user')
          AND source_ip IS NOT NULL
        GROUP BY source_ip
        HAVING COUNT(*) >= 10
           AND NOT EXISTS (
               SELECT 1
               FROM log_events success
               WHERE success.source_ip = log_events.source_ip
                 AND success.event_type = 'login_success'
           );
    """

    cur.execute(sql)
    results = cur.fetchall()

    for ip, failures, usernames in results:
        severity = "high" if usernames >= 4 else "medium"
        description = (
            f"{failures} falhas de login, tentando acessar "
            f"{usernames} nomes de usu\u00e1rio diferentes, sem login bem-sucedido."
        )
        _insert_alert(cur, "suspicious_ip", ip, severity, description)

    return len(results)


def detect_odd_hours(cur):
    sql = """
        SELECT
            source_ip,
            COUNT(*) AS successes
        FROM log_events
        WHERE event_type = 'login_success'
          AND source_ip IS NOT NULL
          AND (
              EXTRACT(HOUR FROM event_time) < 6
              OR EXTRACT(HOUR FROM event_time) >= 22
          )
        GROUP BY source_ip;
    """

    cur.execute(sql)
    results = cur.fetchall()

    for ip, successes in results:
        description = (
            f"{successes} login(s) bem-sucedido(s) "
            f"em hor\u00e1rio incomum (entre 22h e 6h)."
        )
        _insert_alert(cur, "odd_hour", ip, "medium", description)

    return len(results)


def detect_honeypot_intrusions(cur):
    """Sessao do Cowrie em que o atacante entrou e executou comandos."""
    sql = """
        SELECT
            host(source_ip) AS ip,
            session_id,
            COUNT(*) FILTER (WHERE event_type = 'command') AS commands
        FROM cowrie_events
        WHERE session_id IS NOT NULL
        GROUP BY source_ip, session_id
        HAVING bool_or(event_type = 'honeypot_login')
           AND COUNT(*) FILTER (WHERE event_type = 'command') >= 1
        ORDER BY source_ip, session_id;
    """

    cur.execute(sql)
    results = cur.fetchall()

    for ip, session, commands in results:
        description = (
            f"Sess\u00e3o {session}: o atacante entrou no honeypot e "
            f"executou {commands} comando(s)."
        )
        _insert_alert(cur, "honeypot_intrusion", ip, "high", description)

    return len(results)


def run_detectors():
    conn = get_connection()
    try:
        with conn, conn.cursor() as cur:
            cur.execute("""
                DELETE FROM alerts
                WHERE alert_type IN (
                    'brute_force',
                    'suspicious_ip',
                    'odd_hour',
                    'honeypot_intrusion'
                );
            """)

            brute = detect_brute_force(cur)
            suspicious = detect_suspicious_ips(cur)
            odd = detect_odd_hours(cur)
            intrusion = detect_honeypot_intrusions(cur)
    finally:
        conn.close()

    return {
        "brute_force": brute,
        "suspicious_ip": suspicious,
        "odd_hour": odd,
        "honeypot_intrusion": intrusion,
    }


def list_alerts():
    conn = get_connection()
    try:
        with conn.cursor() as cur:
            cur.execute("""
                SELECT alert_type, source_ip, severity, description, created_at
                FROM alerts
                ORDER BY
                    CASE severity
                        WHEN 'high' THEN 1
                        WHEN 'medium' THEN 2
                        ELSE 3
                    END,
                    created_at DESC
                LIMIT 50;
            """)
            return cur.fetchall()
    finally:
        conn.close()
