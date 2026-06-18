#!/usr/bin/env python3
"""
gerar_relatorio.py — Relatório final único (Markdown) da coleta conjunta.

Consolida, por algoritmo, as quatro métricas do estudo a partir de UMA captura
do bench_energia.py:
  - Tempo de execução (média, p95, p99) — p95/p99 relevantes p/ ML-DSA;
  - Pegada de memória (heap e stack por operação; tamanhos de chave/assinatura);
  - Energia (E = P × t): total (comparável ao Lima) e líquida (descontando idle).

Uso:
    python3 gerar_relatorio.py [resultados_energia/energia_<ts>]
    (sem argumento: usa a captura mais recente em resultados_energia/)

Saída: <base>_relatorio.md
"""
import glob
import re
import statistics
import sys
from collections import defaultdict

from analyze_pqc_stats import load_rows, aggregate
from analyze_energia import load_ina, load_marks, mwh

OP_ORDER = {"KeyGen": 0, "Sign": 1, "Verify": 2}


def latest_base():
    inas = sorted(glob.glob("resultados_energia/energia_*_ina.csv"))
    return inas[-1][: -len("_ina.csv")] if inas else None


def energy_per_config(base):
    """Retorna ({config: {'p_med','p_liq'}}, idle_mW). P média da janela F2."""
    ina = load_ina(f"{base}_ina.csv")
    janelas, bench_end, idle_start = load_marks(f"{base}_marks.csv")
    if not ina:
        return {}, 0.0
    t_fim = bench_end if bench_end else ina[-1][0]
    for w in janelas.values():
        if w[1] is None:
            w[1] = t_fim
    if idle_start is not None:
        idle_pots = [p for (ht, p) in ina if ht >= idle_start]
        idle = statistics.fmean(idle_pots) if idle_pots else 0.0
    else:
        idle = 0.0
    out = {}
    for name, (t0, t1) in janelas.items():
        pots = [p for (ht, p) in ina if t0 <= ht < t1]
        if pots:
            p_med = statistics.fmean(pots)
            out[name] = {"p_med": p_med, "p_liq": max(p_med - idle, 0.0)}
    return out, idle


def parse_artifacts(base):
    """Extrai tamanhos sig/pubkey/privkey (bytes) do log, por config."""
    sizes = {}
    cur = None
    try:
        lines = open(f"{base}_c6.log", encoding="utf-8", errors="replace")
    except OSError:
        return sizes
    for raw in lines:
        line = raw.split("\t", 1)[-1]
        m = re.search(r"PROFILING: (\S+)", line)
        if m:
            cur = m.group(1)
        m = re.search(r"sig=(\d+) \| pubkey=(\d+) \| privkey=(\d+)", line)
        if m and cur:
            sizes[cur] = (int(m.group(1)), int(m.group(2)), int(m.group(3)))
    return sizes


def main():
    base = (sys.argv[1] if len(sys.argv) > 1 else latest_base())
    if not base:
        print("Nenhuma captura encontrada em resultados_energia/.", file=sys.stderr)
        return 1
    base = base.rstrip("_")

    stats = aggregate(load_rows([f"{base}_c6.csv"]))
    energy, idle = energy_per_config(base)
    artifacts = parse_artifacts(base)

    # agrupa stats por config
    by_cfg = defaultdict(dict)
    for s in stats:
        by_cfg[s["config"]][s["operation"]] = s

    ts = base.split("energia_")[-1]
    out = [f"# Relatório de Benchmark PQC — ESP32-C6\n",
           f"_Captura: `{ts}` · idle de referência: **{idle:.1f} mW** "
           f"· energia por E = P × t (método Lima 2025)_\n",
           "Energia **total** usa a potência total (comparável ao baseline clássico); "
           "**líquida** desconta o idle (custo puro da cripto).\n"]

    # ordena configs preservando a ordem do firmware (núcleo primeiro)
    seen = [c for c in dict.fromkeys(s["config"] for s in stats)]
    for cfg in seen:
        out.append(f"\n## {cfg}\n")
        if cfg in artifacts:
            sg, pk, sk = artifacts[cfg]
            out.append(f"_Artefatos: assinatura **{sg} B** · chave pública **{pk} B** "
                       f"· chave privada **{sk} B**_\n")
        e = energy.get(cfg, {})
        pm, pl = e.get("p_med"), e.get("p_liq")
        if pm is not None:
            out.append(f"_Potência média: **{pm:.1f} mW** (total) · **{pl:.1f} mW** (líquida)_\n")
        out.append("\n| Operação | N | Tempo méd (ms) | p95 (ms) | p99 (ms) | "
                   "Heap (B) | Stack (B) | E_total (mWh) | E_líq (mWh) |")
        out.append("|---|--:|--:|--:|--:|--:|--:|--:|--:|")
        for op in sorted(by_cfg[cfg], key=lambda o: OP_ORDER.get(o, 9)):
            s = by_cfg[cfg][op]
            if pm is not None:
                et = f"{mwh(pm, s['mean_us']):.5f}"
                el = f"{mwh(pl, s['mean_us']):.5f}"
            else:
                et = el = "—"
            out.append(f"| {op} | {s['n']} | {s['mean_us']/1000:.2f} | "
                       f"{s['p95_us']/1000:.2f} | {s['p99_us']/1000:.2f} | "
                       f"{s['mean_heap']:.0f} | {s['mean_stack']:.0f} | {et} | {el} |")

    # sumário comparativo (energia total por operação)
    out.append("\n## Sumário — energia total por operação (mWh)\n")
    out.append("| Algoritmo | KeyGen | Sign | Verify |")
    out.append("|---|--:|--:|--:|")
    for cfg in seen:
        e = energy.get(cfg, {})
        pm = e.get("p_med")
        def cell(op):
            s = by_cfg[cfg].get(op)
            return f"{mwh(pm, s['mean_us']):.5f}" if (s and pm is not None) else "—"
        out.append(f"| {cfg} | {cell('KeyGen')} | {cell('Sign')} | {cell('Verify')} |")

    out_path = f"{base}_relatorio.md"
    with open(out_path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(out) + "\n")
    print(f"Relatório gerado: {out_path}")
    print(f"  {len(seen)} algoritmos · idle {idle:.1f} mW")
    return 0


if __name__ == "__main__":
    sys.exit(main())
