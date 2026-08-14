#!/usr/bin/env python3
"""
analyze_pqc_stats.py — Pós-processamento estatístico dos CSVs do benchmark PQC.

Lê um ou mais CSVs gerados por capture_c6.py (schema:
Config,Operation,StringSize,Type,Iteration,Time_us,HeapUsed,StackUsed),
agrupa por (Config, Operation, StringSize) e calcula, sobre Time_us:
n, média, desvio-padrão amostral, coeficiente de variação (CV%),
mínimo, mediana, percentil 95, percentil 99 e máximo.

Os percentis 95/99 são exigidos pela metodologia especialmente para o
ML-DSA (Sign), cujo rejection sampling produz tempo não determinístico de
cauda longa — a média sozinha esconderia o pior caso.

Uso:
    python3 analyze_pqc_stats.py                      # todos os CSVs em resultados_c6/
    python3 analyze_pqc_stats.py arquivo1.csv ...     # CSVs específicos
    python3 analyze_pqc_stats.py -o resumo.csv        # define o CSV de saída
    python3 analyze_pqc_stats.py --mldsa-sign         # só ML-DSA Sign (foco p95/p99)

Sem dependências externas (apenas a biblioteca padrão).
"""
import argparse
import csv
import glob
import math
import os
import statistics
import sys
from collections import defaultdict

HEADER_FIRST_FIELD = "Config"  # linhas de cabeçalho repetidas a ignorar


def percentile(data, p):
    """Percentil por interpolação linear (mesmo método do numpy 'linear')."""
    if not data:
        return float("nan")
    s = sorted(data)
    if len(s) == 1:
        return float(s[0])
    k = (len(s) - 1) * (p / 100.0)
    f = math.floor(k)
    c = math.ceil(k)
    if f == c:
        return float(s[int(k)])
    return s[f] + (s[c] - s[f]) * (k - f)


def load_rows(paths):
    """Carrega linhas válidas de todos os CSVs, ignorando cabeçalhos repetidos."""
    rows = []
    for path in paths:
        with open(path, newline="") as fh:
            for fields in csv.reader(fh):
                if len(fields) < 8:
                    continue
                if fields[0] == HEADER_FIRST_FIELD:  # cabeçalho (repetido por config)
                    continue
                try:
                    rows.append(
                        {
                            "config": fields[0],
                            "operation": fields[1],
                            "string_size": int(fields[2]),
                            "type": fields[3],
                            "time_us": int(fields[5]),
                            "heap": int(fields[6]),
                            "stack": int(fields[7]),
                        }
                    )
                except ValueError:
                    continue  # linha malformada/parcial
    return rows


def aggregate(rows):
    """Agrupa por (config, operation, string_size, tail?).

    First/Subsequent (bench clássico) são JUNTADOS num grupo só; o bloco de
    cauda do ML-DSA (Type=TailFixed256, N=1000 em 256 B) fica num grupo
    SEPARADO do sweep — misturá-los daria n=1100 em 256 B vs n=100 nos demais
    tamanhos, desequilibrando qualquer comparação/regressão por tamanho.
    """
    groups = defaultdict(list)
    for r in rows:
        tail = r.get("type", "") == "TailFixed256"
        groups[(r["config"], r["operation"], r["string_size"], tail)].append(r)
    out = []
    for (config, op, size, tail), items in groups.items():
        times = [it["time_us"] for it in items if it["time_us"] > 0]
        if not times:
            continue
        mean = statistics.fmean(times)
        std = statistics.stdev(times) if len(times) > 1 else 0.0
        cv = (std / mean * 100.0) if mean else 0.0
        out.append(
            {
                "config": config,
                "operation": op,
                "string_size": size,
                "tail": tail,
                "n": len(times),
                "mean_us": mean,
                "std_us": std,
                "cv_pct": cv,
                "min_us": min(times),
                "median_us": statistics.median(times),
                "p95_us": percentile(times, 95),
                "p99_us": percentile(times, 99),
                "max_us": max(times),
                "mean_heap": statistics.fmean([it["heap"] for it in items]),
                "mean_stack": statistics.fmean([it["stack"] for it in items]),
            }
        )
    op_order = {"KeyGen": 0, "Sign": 1, "Verify": 2}
    out.sort(key=lambda d: (d["config"], op_order.get(d["operation"], 9),
                            d["string_size"], d["tail"]))
    return out


def write_csv(stats, out_path):
    cols = [
        "Config", "Operation", "StringSize", "Block", "N",
        "Mean_us", "Std_us", "CV_pct", "Min_us",
        "Median_us", "P95_us", "P99_us", "Max_us",
        "MeanHeap", "MeanStack",
    ]
    with open(out_path, "w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(cols)
        for s in stats:
            w.writerow([
                s["config"], s["operation"], s["string_size"],
                "Tail256" if s["tail"] else "Sweep", s["n"],
                f"{s['mean_us']:.1f}", f"{s['std_us']:.1f}", f"{s['cv_pct']:.1f}",
                s["min_us"], f"{s['median_us']:.1f}",
                f"{s['p95_us']:.1f}", f"{s['p99_us']:.1f}", s["max_us"],
                f"{s['mean_heap']:.0f}", f"{s['mean_stack']:.0f}",
            ])


def print_table(stats):
    hdr = (
        f"{'Config':<26} {'Op':<7} {'Size':>5} {'Blk':<5} {'N':>4} "
        f"{'Mean(ms)':>9} {'Std':>7} {'CV%':>6} "
        f"{'P95(ms)':>9} {'P99(ms)':>9} {'Max(ms)':>9}"
    )
    print(hdr)
    print("-" * len(hdr))
    for s in stats:
        blk = "tail" if s["tail"] else "sweep"
        print(
            f"{s['config']:<26} {s['operation']:<7} {s['string_size']:>5} {blk:<5} {s['n']:>4} "
            f"{s['mean_us']/1000:>9.2f} {s['std_us']/1000:>7.2f} {s['cv_pct']:>6.1f} "
            f"{s['p95_us']/1000:>9.2f} {s['p99_us']/1000:>9.2f} {s['max_us']/1000:>9.2f}"
        )


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("csvs", nargs="*", help="CSVs a processar (padrão: resultados_c6/*.csv)")
    ap.add_argument("-o", "--out", default="resultados_c6/stats_resumo.csv", help="CSV de resumo de saída")
    ap.add_argument("--mldsa-sign", action="store_true", help="filtra só ML-DSA Sign (foco p95/p99)")
    args = ap.parse_args()

    paths = args.csvs or sorted(glob.glob("resultados_c6/*.csv"))
    paths = [p for p in paths if not os.path.basename(p).startswith("stats_")]
    if not paths:
        print("Nenhum CSV encontrado.", file=sys.stderr)
        return 1

    rows = load_rows(paths)
    if not rows:
        print("Nenhuma linha de dados válida nos CSVs.", file=sys.stderr)
        return 1

    stats = aggregate(rows)
    if args.mldsa_sign:
        stats = [s for s in stats if "ML_DSA" in s["config"] and s["operation"] == "Sign"]

    print(f"Arquivos: {len(paths)} | linhas válidas: {len(rows)} | grupos: {len(stats)}\n")
    print_table(stats)
    write_csv(stats, args.out)
    print(f"\nResumo salvo em: {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
