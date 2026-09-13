#!/usr/bin/env python3
"""
gerar_estatistica.py — Resumo estatístico por (config, operação) de uma captura.

Gera <base>_estatistica.csv (CRLF) com N, média, mediana, desvio, CV, p95/p99,
mín/máx e heap/stack máximos, sobre TODAS as medições (sweep + cauda),
em ordem alfabética de (config, operação). É o
formato dos _estatistica.csv versionados das fases do modo exploratório.

Uso:
    python3 gerar_estatistica.py resultados_energia/energia_<ts>
"""
import csv
import statistics
import sys
from collections import defaultdict

from analyze_pqc_stats import percentile

HEADER = ("Config,Operation,N,Media_ms,Mediana_ms,Desvio_ms,CV_pct,"
          "P95_ms,P99_ms,Min_ms,Max_ms,HeapUsed_B,StackUsed_B")


def main():
    if len(sys.argv) != 2:
        print(__doc__, file=sys.stderr)
        return 1
    base = sys.argv[1].rstrip("_")
    grupos, ordem = defaultdict(list), []
    with open(f"{base}_c6.csv", newline="") as fh:
        for r in csv.DictReader(fh):
            if r["Config"] == "Config":
                continue
            k = (r["Config"], r["Operation"])
            if k not in grupos:
                ordem.append(k)
            grupos[k].append(r)
    linhas = [HEADER]
    for k in sorted(ordem):  # ordem alfabética (config, operação)
        rs = grupos[k]
        t = sorted(float(r["Time_us"]) / 1000 for r in rs)
        m = statistics.mean(t)
        sd = statistics.stdev(t) if len(t) > 1 else 0.0
        linhas.append(
            f"{k[0]},{k[1]},{len(t)},{m:.3f},{statistics.median(t):.3f},{sd:.3f},"
            f"{100 * sd / m:.1f},{percentile(t, 95):.3f},{percentile(t, 99):.3f},"
            f"{t[0]:.3f},{t[-1]:.3f},{max(int(r['HeapUsed']) for r in rs)},"
            f"{max(int(r['StackUsed']) for r in rs)}")
    out = f"{base}_estatistica.csv"
    with open(out, "w", newline="") as fh:
        fh.write("\r\n".join(linhas) + "\r\n")
    print(f"Estatística gerada: {out} ({len(ordem)} linhas)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
