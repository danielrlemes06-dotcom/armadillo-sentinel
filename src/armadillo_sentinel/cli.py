import argparse
import sys
from pathlib import Path

import psycopg2

from . import __version__
from .db import insert_events
from .detectors import list_alerts, run_detectors
from .parser import parse_file


def _print_reports(reports, titles):
    for name, df in reports.items():
        print(f"\n=== {titles[name]} ===")
        print(df.to_string(index=False) if not df.empty else "(sem dados)")


def _export_csv(reports, out_dir="reports"):
    out = Path(out_dir)
    out.mkdir(exist_ok=True)
    for name, df in reports.items():
        df.to_csv(out / f"{name}.csv", index=False)
    print(f"\nCSVs salvos em {out}/")


def _demo(data_dir: Path = Path("data/samples")):
    """Importa exemplos, roda detectores e imprime resumo. Idempotente."""
    auth_log = data_dir / "auth.log"
    cowrie_log = data_dir / "cowrie.json"

    print("=== ARMADILLO SENTINEL DEMO ===")
    print(f"Importando {auth_log}...")
    events = parse_file(auth_log)
    total_auth = insert_events(events)
    print(f"  {total_auth} eventos importados")

    print(f"Importando {cowrie_log}...")
    events = parse_file(cowrie_log)
    total_cowrie = insert_events(events)
    print(f"  {total_cowrie} eventos importados")

    print("\nRodando detectores...")
    results = run_detectors()

    print("\n=== RESUMO DOS ALERTAS ===")
    for name, total in results.items():
        print(f"  {name}: {total}")
    total_alerts = sum(results.values())
    print(f"  Total: {total_alerts}")

    if total_alerts > 0:
        print("\n=== DETALHES ===")
        alerts = list_alerts()
        for alert in alerts:
            alert_type, ip, severity, description, created_at = alert
            print(f"  [{severity.upper()}] {alert_type} - {ip}: {description}")

    return total_alerts


def main(argv=None):
    ap = argparse.ArgumentParser(prog="sentinel")
    ap.add_argument("--version", action="version", version=f"sentinel {__version__}")
    sub = ap.add_subparsers(dest="command", required=True)

    imp = sub.add_parser("import", help="Importa logs para o banco")
    imp.add_argument("path", help="Caminho do arquivo de log")
    imp.add_argument("--year", type=int, default=None)

    sub.add_parser("detect", help="Executa os detectores de seguran\u00e7a")
    sub.add_parser("alerts", help="Lista os alertas encontrados")

    rep = sub.add_parser("report", help="Exibe os relat\u00f3rios estat\u00edsticos")
    rep.add_argument(
        "--csv", action="store_true", help="Exporta os relat\u00f3rios para a pasta reports/"
    )

    sub.add_parser("demo", help="Importa exemplos, roda detectores e mostra resumo (idempotente)")

    args = ap.parse_args(argv)

    try:
        _run(args)
    except FileNotFoundError as exc:
        print(f"Erro: arquivo não encontrado: {exc.filename}", file=sys.stderr)
        raise SystemExit(1) from exc
    except PermissionError as exc:
        print(
            f"Erro: sem permissão para ler/escrever: {exc.filename or exc}",
            file=sys.stderr,
        )
        raise SystemExit(1) from exc
    except OSError as exc:
        print(f"Erro de leitura/escrita: {exc}", file=sys.stderr)
        raise SystemExit(1) from exc
    except psycopg2.OperationalError as exc:
        print(
            "Erro: não foi possível conectar ao PostgreSQL. "
            "Verifique se o banco está no ar e as variáveis POSTGRES_*.",
            file=sys.stderr,
        )
        raise SystemExit(1) from exc


def _run(args):
    if args.command == "import":
        events = parse_file(args.path, year=args.year)
        total = insert_events(events)
        print(f"{total} eventos importados de {args.path}")

    elif args.command == "detect":
        results = run_detectors()
        print("\n=== RESULTADO DA AN\u00c1LISE ===")
        for name, total in results.items():
            print(f"{name}: {total} alerta(s)")

        print(f"Total: {sum(results.values())} alerta(s)")

    elif args.command == "alerts":
        alerts = list_alerts()

        print("\n=== ALERTAS DO ARMADILLO SENTINEL ===")

        if not alerts:
            print("Nenhum alerta encontrado.")
            return

        for alert in alerts:
            alert_type, ip, severity, description, created_at = alert
            print(f"\nTipo: {alert_type}")
            print(f"IP: {ip}")
            print(f"Severidade: {severity.upper()}")
            print(f"Descri\u00e7\u00e3o: {description}")
            print(f"Calculado em: {created_at}")

    elif args.command == "report":
        # importados aqui para os outros comandos nao carregarem o pandas
        from .cowrie_reports import TITLES as COWRIE_TITLES
        from .cowrie_reports import build_cowrie_reports
        from .reports import TITLES, build_reports

        reports = build_reports()
        cowrie = build_cowrie_reports()
        _print_reports(reports, TITLES)
        if not cowrie["sessoes"].empty:
            _print_reports(cowrie, COWRIE_TITLES)
        if args.csv:
            _export_csv({**reports, **cowrie})

    elif args.command == "demo":
        _demo()


if __name__ == "__main__":
    main()
