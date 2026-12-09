from contextlib import closing
from importlib.metadata import version as pkg_version

import altair as alt
import pandas as pd
import streamlit as st

from armadillo_sentinel.cowrie_reports import build_cowrie_reports
from armadillo_sentinel.db import get_connection
from armadillo_sentinel.reports import build_reports, fetch_df

st.set_page_config(
    page_title="Armadillo Sentinel",
    page_icon="🛡️",
    layout="wide",
)

ALERTS_SQL = """
    SELECT severity AS severidade, alert_type AS tipo, host(source_ip) AS ip,
           description AS descricao, created_at AS calculado_em
    FROM alerts
    ORDER BY CASE severity WHEN 'high' THEN 0 WHEN 'medium' THEN 1 ELSE 2 END, id
"""


@st.cache_data(ttl=30)
def load_data():
    reports = build_reports()
    with closing(get_connection()) as conn, conn.cursor() as cur:
        alerts = fetch_df(cur, ALERTS_SQL)
    return reports, alerts


def ranking(df):
    if df.empty:
        st.write("Sem dados.")
        return
    st.dataframe(
        df,
        hide_index=True,
        column_config={
            "falhas": st.column_config.ProgressColumn(
                "falhas", min_value=0, max_value=int(df["falhas"].max()), format="%d"
            )
        },
    )


def format_datetime_no_microseconds(dt):
    """Formata datetime removendo microssegundos, apenas para exibição."""
    if pd.isna(dt):
        return ""
    return dt.strftime("%d/%m/%Y %H:%M")


def severity_badge(severity: str) -> str:
    """Retorna emoji colorido para severidade."""
    colors = {"high": "🔴", "medium": "🟡", "low": "🟢"}
    return f"{colors.get(severity, '⚪')} {severity.upper()}"


# Configuração do tema Altair para eixos começando em zero
alt.theme.enable("dark")


st.title("🛡️ Armadillo Sentinel")
st.caption("Painel de análise de logs de autenticação SSH")

if st.button("Atualizar dados"):
    st.cache_data.clear()

try:
    reports, alerts = load_data()
except Exception as exc:
    st.error(f"Não foi possível ler o banco: {exc}")
    st.stop()

resumo = reports["resumo"].iloc[0]
c1, c2, c3, c4, c5 = st.columns(5)
c1.metric("Eventos", int(resumo["eventos"]))
c2.metric("Falhas de login", int(resumo["falhas"]))
c3.metric("Logins bem-sucedidos", int(resumo["sucessos"]))
c4.metric("IPs distintos", int(resumo["ips_distintos"]))
c5.metric("Alertas", len(alerts))

if pd.notna(resumo["primeiro_evento"]):
    inicio = format_datetime_no_microseconds(resumo["primeiro_evento"])
    fim = format_datetime_no_microseconds(resumo["ultimo_evento"])
    st.caption(f"Período analisado: {inicio} a {fim} (UTC)")

st.subheader("Alertas")
if alerts.empty:
    st.info("Nenhum alerta. Rode 'sentinel detect' para gerá-los.")
else:
    # Adiciona coluna formatada com badge de severidade
    alerts_display = alerts.copy()
    alerts_display["severidade"] = alerts_display["severidade"].apply(severity_badge)
    alerts_display["calculado_em"] = alerts_display["calculado_em"].apply(
        format_datetime_no_microseconds
    )
    st.dataframe(
        alerts_display,
        hide_index=True,
        column_config={
            "severidade": st.column_config.TextColumn("Severidade"),
            "tipo": st.column_config.TextColumn("Tipo"),
            "ip": st.column_config.TextColumn("IP"),
            "descricao": st.column_config.TextColumn("Descrição", width="large"),
            "calculado_em": st.column_config.TextColumn("Calculado em"),
        },
    )

# Gráfico: Falhas por hora do dia (Altair com eixo Y começando em 0)
left, right = st.columns(2)
with left:
    st.subheader("Falhas por hora do dia")
    df_horas = reports["falhas_por_hora"][["hora", "falhas"]].copy()
    chart_horas = (
        alt.Chart(df_horas)
        .mark_bar(color="#4C9AFF")
        .encode(
            x=alt.X("hora:O", title="Hora (UTC)", axis=alt.Axis(labelAngle=0)),
            y=alt.Y("falhas:Q", title="Falhas", scale=alt.Scale(zero=True)),
            tooltip=["hora", "falhas"],
        )
        .properties(height=300)
    )
    st.altair_chart(chart_horas, use_container_width=True)

with right:
    st.subheader("Eventos por dia")
    df_dias = reports["eventos_por_dia"].copy()
    df_dias["dia_str"] = df_dias["dia"].astype(str)
    df_melted = df_dias.melt(
        id_vars=["dia_str"], value_vars=["falhas", "sucessos"], var_name="tipo", value_name="count"
    )
    chart_dias = (
        alt.Chart(df_melted)
        .mark_bar()
        .encode(
            x=alt.X("dia_str:O", title="Dia", axis=alt.Axis(labelAngle=-45)),
            y=alt.Y("count:Q", title="Eventos", scale=alt.Scale(zero=True)),
            color=alt.Color("tipo:N", title="Tipo", scale=alt.Scale(domain=["falhas", "sucessos"], range=["#FF6B6B", "#4ECDC4"])),
            tooltip=["dia_str", "tipo", "count"],
        )
        .properties(height=300)
    )
    st.altair_chart(chart_dias, use_container_width=True)

left, right = st.columns(2)
with left:
    st.subheader("IPs com mais falhas")
    ranking(reports["top_ips_falhas"])
with right:
    st.subheader("Usuários mais visados")
    ranking(reports["usuarios_mais_visados"])


@st.cache_data(ttl=30)
def load_cowrie():
    return build_cowrie_reports()


st.divider()
st.header("🐄 Honeypot (Cowrie)")
try:
    cowrie = load_cowrie()
except Exception as exc:
    st.warning(f"Visão do Cowrie indisponível: {exc}")
    cowrie = None

if cowrie is not None:
    if cowrie["sessoes"].empty:
        st.info("Nenhum evento do Cowrie importado. Use 'sentinel import' com um arquivo cowrie.json.")
    else:
        left, right = st.columns(2)
        with left:
            st.subheader("Senhas mais tentadas (mascaradas)")
            st.dataframe(cowrie["top_senhas"], hide_index=True)
            st.caption(
                "As senhas são agrupadas pelo valor real, mas exibidas apenas como "
                "máscara e fingerprint. Os dados brutos permanecem em log_events."
            )
        with right:
            st.subheader("Comandos mais executados")
            st.dataframe(cowrie["top_comandos"], hide_index=True)
        st.subheader("Sessões")
        sessoes_display = cowrie["sessoes"].copy()
        sessoes_display["inicio"] = sessoes_display["inicio"].apply(format_datetime_no_microseconds)
        sessoes_display["fim"] = sessoes_display["fim"].apply(format_datetime_no_microseconds)
        st.dataframe(sessoes_display, hide_index=True)


# Rodapé com versão e link do repositório
try:
    ver = pkg_version("armadillo-sentinel")
except Exception:
    ver = "0.1.0"

st.divider()
st.caption(f"Armadillo Sentinel v{ver} — https://github.com/danielrlemes06-dotcom/armadillo-sentinel")