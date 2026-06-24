#!/usr/bin/env python3
"""
autonomia.py — Modelo de duty-cycle: converte a energia por operação (mWh, já
medida por analyze_energia.py via E = P × t, método Lima 2025) em AUTONOMIA DE
BATERIA (meses) para um perfil de uso realista.

Fecha o elo "mWh por operação → meses de bateria", comparando os esquemas PQC
sob um mesmo cenário de duty-cycle (eventos por dia + deep sleep entre eventos).

Modelo de energia diária para um nó que assina periodicamente:

    E_ativa_evento = energia da operação escolhida (mWh)   [do CSV de resultado]
    t_ativo_evento = tempo da operação (s)                  [do CSV de resultado]

    E_ativa_dia  = E_ativa_evento × eventos_por_dia
    t_ativo_dia  = t_ativo_evento × eventos_por_dia
    t_sleep_dia  = 24 h − t_ativo_dia
    P_sleep      = corrente_deep_sleep × tensao             [mW]
    E_sleep_dia  = P_sleep × t_sleep_dia                    [mWh]
    E_total_dia  = E_ativa_dia + E_sleep_dia

    cap_utilizavel = bateria_mAh × tensao × rendimento      [mWh]
    autonomia_dias = cap_utilizavel / E_total_dia
    autonomia_meses = autonomia_dias / 30.44

Uso:
    python3 autonomia.py [arquivo_resultado.csv]
    (sem argumento, auto-detecta o *_resultado.csv mais recente em resultados_energia/)

As premissas (eventos/dia, bateria, tensão, rendimento, deep sleep) são todas
parametrizáveis por flags e ficam registradas no Markdown gerado, para a tese
poder citá-las com transparência.
"""
import argparse
import csv
import glob
import os
import sys

# Constante de conversão dias → meses (mês médio gregoriano = 365.25 / 12).
DIAS_POR_MES = 30.44

# Mapa: operação escolhida → colunas de tempo e de energia (total) no CSV.
COLUNAS_OP = {
    "sign": ("t_sign_us", "E_sign_tot_mWh"),
    "keygen": ("t_keygen_us", "E_keygen_tot_mWh"),
    "verify": ("t_verify_us", "E_verify_tot_mWh"),
}


def erro(msg):
    """Imprime erro em stderr e encerra com código != 0 (sem stacktrace)."""
    print(f"ERRO: {msg}", file=sys.stderr)
    sys.exit(1)


def detectar_resultado_mais_recente():
    """Retorna o caminho do *_resultado.csv mais novo em resultados_energia/."""
    raiz = os.path.dirname(os.path.abspath(__file__))
    padrao = os.path.join(raiz, "resultados_energia", "*_resultado.csv")
    candidatos = glob.glob(padrao)
    if not candidatos:
        erro(
            "nenhum '*_resultado.csv' encontrado em resultados_energia/. "
            "Rode o analyze_energia.py antes, ou passe o arquivo como argumento."
        )
    return max(candidatos, key=os.path.getmtime)


def base_do_resultado(caminho):
    """Deriva o prefixo base (sem o sufixo _resultado.csv) p/ nomear a saída."""
    nome = os.path.basename(caminho)
    if nome.endswith("_resultado.csv"):
        return nome[: -len("_resultado.csv")]
    return os.path.splitext(nome)[0]


def ler_csv(caminho, col_tempo, col_energia):
    """Lê o CSV de resultado e devolve a lista de linhas relevantes.

    Cada item: dict com Config, t_us, t_s, e_mWh. Linhas com energia/tempo
    vazios são puladas (com aviso), pois aquele algoritmo não tem a operação.
    """
    try:
        with open(caminho, newline="") as fh:
            leitor = csv.DictReader(fh)
            campos = leitor.fieldnames or []
            faltando = [c for c in ("Config", col_tempo, col_energia) if c not in campos]
            if faltando:
                erro(
                    f"colunas ausentes no CSV ({caminho}): {', '.join(faltando)}. "
                    "O arquivo é mesmo um '*_resultado.csv' do analyze_energia.py?"
                )
            linhas = []
            for d in leitor:
                config = d.get("Config", "").strip()
                bruto_t = (d.get(col_tempo) or "").strip()
                bruto_e = (d.get(col_energia) or "").strip()
                if not config:
                    continue
                if not bruto_t or not bruto_e:
                    print(
                        f"AVISO: '{config}' sem dados de {col_energia}/{col_tempo}; "
                        "pulando esse algoritmo.",
                        file=sys.stderr,
                    )
                    continue
                try:
                    t_us = float(bruto_t)
                    e_mWh = float(bruto_e)
                except ValueError:
                    print(
                        f"AVISO: '{config}' com valores não-numéricos; pulando.",
                        file=sys.stderr,
                    )
                    continue
                linhas.append(
                    {"Config": config, "t_us": t_us, "t_s": t_us / 1e6, "e_mWh": e_mWh}
                )
            return linhas
    except FileNotFoundError:
        erro(f"arquivo não encontrado: {caminho}")
    except PermissionError:
        erro(f"sem permissão para ler: {caminho}")
    except OSError as exc:
        erro(f"falha ao ler '{caminho}': {exc}")


def calcular(linhas, args):
    """Aplica o modelo de duty-cycle, devolvendo uma lista de resultados por algoritmo."""
    cap_utilizavel = args.bateria_mah * args.tensao_v * args.rendimento  # mWh
    p_sleep_mW = (args.deep_sleep_ua / 1000.0) * args.tensao_v  # µA→mA × V = mW
    segundos_dia = 24 * 3600.0

    resultados = []
    for ln in linhas:
        e_ativa_evento = ln["e_mWh"]
        t_ativo_evento = ln["t_s"]

        e_ativa_dia = e_ativa_evento * args.eventos_por_dia
        t_ativo_dia = t_ativo_evento * args.eventos_por_dia

        t_sleep_dia = segundos_dia - t_ativo_dia  # s
        # Se a carga de trabalho não cabe em 24h, o duty-cycle é inviável.
        viavel = t_sleep_dia > 0
        if not viavel:
            t_sleep_dia = 0.0

        e_sleep_dia = p_sleep_mW * (t_sleep_dia / 3600.0)  # mWh
        e_total_dia = e_ativa_dia + e_sleep_dia

        if e_total_dia <= 0:
            autonomia_dias = float("inf")
        else:
            autonomia_dias = cap_utilizavel / e_total_dia
        autonomia_meses = autonomia_dias / DIAS_POR_MES

        resultados.append(
            {
                "Config": ln["Config"],
                "e_ativa_evento": e_ativa_evento,
                "e_ativa_dia": e_ativa_dia,
                "e_sleep_dia": e_sleep_dia,
                "e_total_dia": e_total_dia,
                "autonomia_dias": autonomia_dias,
                "autonomia_meses": autonomia_meses,
                "viavel": viavel,
            }
        )
    # Ordena da maior para a menor autonomia (melhor esquema primeiro).
    resultados.sort(key=lambda r: r["autonomia_meses"], reverse=True)
    return resultados, cap_utilizavel, p_sleep_mW


def fmt_meses(r):
    """Formata os meses, marcando perfis inviáveis (trabalho não cabe em 24h)."""
    if not r["viavel"]:
        return "inviável*"
    return f"{r['autonomia_meses']:.2f}"


def imprimir_tabela(resultados, args, op_energia):
    """Imprime a tabela de autonomia no terminal."""
    print(f"\nPerfil: {args.eventos_por_dia} evento(s)/dia da operação '{args.op}' "
          f"(coluna {op_energia})")
    print(f"Bateria: {args.bateria_mah} mAh @ {args.tensao_v} V, rendimento "
          f"{args.rendimento:.0%}; deep sleep {args.deep_sleep_ua} µA\n")
    hdr = (
        f"{'Algoritmo':<26} {'E_evt':>9} {'E_ativa/d':>10} {'E_sleep/d':>10} "
        f"{'E_tot/d':>10} {'Dias':>9} {'Meses':>10}"
    )
    print(hdr)
    print(f"{'':<26} {'(mWh)':>9} {'(mWh)':>10} {'(mWh)':>10} {'(mWh)':>10} {'':>9} {'':>10}")
    print("-" * len(hdr))
    for r in resultados:
        dias = "inviável*" if not r["viavel"] else f"{r['autonomia_dias']:.1f}"
        print(
            f"{r['Config']:<26} {r['e_ativa_evento']:>9.5f} {r['e_ativa_dia']:>10.4f} "
            f"{r['e_sleep_dia']:>10.4f} {r['e_total_dia']:>10.4f} {dias:>9} "
            f"{fmt_meses(r):>10}"
        )
    if any(not r["viavel"] for r in resultados):
        print("\n* inviável: o trabalho ativo do perfil não cabe em 24h "
              "(reduza --eventos-por-dia).")


def salvar_markdown(resultados, args, op_tempo, op_energia, cap_utilizavel,
                    p_sleep_mW, base, csv_origem):
    """Salva o Markdown <base>_autonomia.md com tabela + bloco de premissas."""
    raiz = os.path.dirname(os.path.abspath(csv_origem))
    saida = os.path.join(raiz, f"{base}_autonomia.md")

    linhas = []
    linhas.append("# Autonomia de bateria — modelo de duty-cycle\n")
    linhas.append(
        "Converte a energia por operação (mWh, medida por `analyze_energia.py` "
        "via E = P × t, método Lima 2025) em autonomia de bateria sob um perfil "
        "de uso periódico com deep sleep entre eventos.\n"
    )
    linhas.append(f"Fonte: `{os.path.basename(csv_origem)}`\n")

    linhas.append("## Autonomia por algoritmo\n")
    linhas.append(
        "| Algoritmo | E ativa/evento (mWh) | E ativa/dia (mWh) | "
        "E sleep/dia (mWh) | E total/dia (mWh) | Autonomia (dias) | "
        "Autonomia (meses) |"
    )
    linhas.append("|---|---:|---:|---:|---:|---:|---:|")
    for r in resultados:
        dias = "inviável*" if not r["viavel"] else f"{r['autonomia_dias']:.1f}"
        linhas.append(
            f"| {r['Config']} | {r['e_ativa_evento']:.5f} | {r['e_ativa_dia']:.4f} "
            f"| {r['e_sleep_dia']:.4f} | {r['e_total_dia']:.4f} | {dias} "
            f"| {fmt_meses(r)} |"
        )
    if any(not r["viavel"] for r in resultados):
        linhas.append(
            "\n\\* inviável: o trabalho ativo do perfil não cabe em 24 h "
            "(reduza `--eventos-por-dia`)."
        )
    linhas.append("")

    linhas.append("## Premissas\n")
    linhas.append("| Parâmetro | Valor | Unidade | Observação |")
    linhas.append("|---|---:|---|---|")
    linhas.append(
        f"| Operação ativa | {args.op} | — | colunas `{op_tempo}` / `{op_energia}` |"
    )
    linhas.append(
        f"| Eventos por dia | {args.eventos_por_dia} | eventos/dia | "
        "nº de assinaturas/dia (default 1440 = 1/min) |"
    )
    linhas.append(
        f"| Capacidade da bateria | {args.bateria_mah} | mAh | célula nominal |"
    )
    linhas.append(
        f"| Tensão nominal | {args.tensao_v} | V | capacidade (mWh) = mAh × V |"
    )
    linhas.append(
        f"| Rendimento | {args.rendimento} | — (fator <1) | eficiência do "
        "regulador/descarga aplicada à capacidade |"
    )
    linhas.append(
        f"| Corrente em deep sleep | {args.deep_sleep_ua} | µA | "
        "PREMISSA: datasheet do ESP32-C6 ~7–15 µA em deep sleep; "
        "substitua por medição real se houver |"
    )
    linhas.append(
        f"| Capacidade utilizável | {cap_utilizavel:.2f} | mWh | "
        "mAh × V × rendimento |"
    )
    linhas.append(
        f"| Potência em deep sleep | {p_sleep_mW:.5f} | mW | "
        "deep_sleep_µA × tensão |"
    )
    linhas.append(
        f"| Dias por mês | {DIAS_POR_MES} | dias | 365.25 / 12 |"
    )
    linhas.append("")

    linhas.append("## Modelo\n")
    linhas.append("```")
    linhas.append("E_ativa_dia   = E_ativa_evento × eventos_por_dia")
    linhas.append("t_ativo_dia   = t_op × eventos_por_dia")
    linhas.append("t_sleep_dia   = 24 h − t_ativo_dia")
    linhas.append("E_sleep_dia   = (deep_sleep_µA × tensão) × t_sleep_dia")
    linhas.append("E_total_dia   = E_ativa_dia + E_sleep_dia")
    linhas.append("cap_utilizável = bateria_mAh × tensão × rendimento")
    linhas.append("autonomia_dias  = cap_utilizável / E_total_dia")
    linhas.append("autonomia_meses = autonomia_dias / 30.44")
    linhas.append("```")
    linhas.append("")
    linhas.append(
        "> Limitação: a energia ativa por evento usa a potência média da janela "
        "(método Lima); a energia de sleep é modelada por corrente nominal de "
        "datasheet, não medida. O modelo ignora overhead de wake-up/rádio."
    )
    linhas.append("")

    try:
        with open(saida, "w") as fh:
            fh.write("\n".join(linhas))
    except OSError as exc:
        erro(f"falha ao escrever o Markdown '{saida}': {exc}")
    return saida


def main():
    ap = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    ap.add_argument(
        "resultado",
        nargs="?",
        default=None,
        help="caminho do *_resultado.csv (default: o mais recente em resultados_energia/)",
    )
    ap.add_argument(
        "--eventos-por-dia",
        type=float,
        default=1440,
        help="nº de operações de assinatura por dia (default 1440 = 1/min)",
    )
    ap.add_argument(
        "--op",
        choices=("sign", "keygen", "verify"),
        default="sign",
        help="operação cuja energia ativa será usada (default sign)",
    )
    ap.add_argument(
        "--bateria-mah",
        type=float,
        default=2000,
        help="capacidade da célula em mAh (default 2000)",
    )
    ap.add_argument(
        "--tensao-v",
        type=float,
        default=3.3,
        help="tensão nominal em V; capacidade(mWh) = mAh × V (default 3.3)",
    )
    ap.add_argument(
        "--rendimento",
        type=float,
        default=0.85,
        help="eficiência do regulador/descarga, fator <1 (default 0.85)",
    )
    ap.add_argument(
        "--deep-sleep-ua",
        type=float,
        default=10.0,
        help="corrente em deep sleep em µA entre eventos. PREMISSA: "
        "ESP32-C6 ~7–15 µA por datasheet; passe medição real se houver (default 10.0)",
    )
    args = ap.parse_args()

    # Validações simples dos parâmetros.
    if args.eventos_por_dia <= 0:
        erro("--eventos-por-dia deve ser > 0.")
    if args.bateria_mah <= 0 or args.tensao_v <= 0:
        erro("--bateria-mah e --tensao-v devem ser > 0.")
    if not (0 < args.rendimento <= 1):
        erro("--rendimento deve estar em (0, 1].")
    if args.deep_sleep_ua < 0:
        erro("--deep-sleep-ua não pode ser negativo.")

    csv_origem = args.resultado or detectar_resultado_mais_recente()
    if not os.path.isfile(csv_origem):
        erro(f"arquivo não encontrado: {csv_origem}")

    op_tempo, op_energia = COLUNAS_OP[args.op]
    linhas = ler_csv(csv_origem, op_tempo, op_energia)
    if not linhas:
        erro(
            f"nenhum algoritmo com dados de '{args.op}' em {csv_origem}. "
            "Verifique se a operação foi medida."
        )

    print(f"Lendo: {csv_origem}")
    resultados, cap_utilizavel, p_sleep_mW = calcular(linhas, args)
    imprimir_tabela(resultados, args, op_energia)
    saida = salvar_markdown(
        resultados, args, op_tempo, op_energia, cap_utilizavel, p_sleep_mW,
        base_do_resultado(csv_origem), csv_origem
    )
    print(f"\nRelatório salvo em: {saida}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
