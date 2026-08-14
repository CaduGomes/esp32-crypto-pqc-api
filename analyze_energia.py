#!/usr/bin/env python3
"""
analyze_energia.py — Estima energia por operação a partir da captura conjunta
(bench_energia.py), no método do Lima (2025): E = P × t.

Para cada config, mede a potência média durante a Fase 2 (janela entre os marcadores
##PROGRESS## fase=2 cfg=N e cfg=N+1) a partir das amostras do INA226, e combina com
os tempos de KeyGen/Sign/Verify medidos pelo bench (CSV do C6):

    E_op (mWh) = P_média_config (mW) × t_op (h)

Reporta energia por KeyGen, por Sign e por Verify. Sign/Verify agregam os tamanhos
como MÉDIA DAS MÉDIAS por tamanho (peso igual por tamanho) e EXCLUEM o bloco de
cauda Type=TailFixed256 — sem isso, o N estratificado faria a média do ML-DSA Sign
ser dominada pelas 1000 amostras de 256 B, incomparável com o Falcon.

Uso:
    python3 analyze_energia.py resultados_energia/energia_<ts>
    (passa o prefixo base; lê _ina.csv, _c6.csv e _marks.csv)
"""
import argparse
import csv
import math
import statistics
import sys
from collections import defaultdict


def load_ina(path):
    """Retorna lista de (host_time, power_mW)."""
    rows = []
    with open(path, newline="") as fh:
        r = csv.DictReader(fh)
        for d in r:
            try:
                rows.append((float(d["host_time"]), float(d["power_mW"])))
            except (ValueError, KeyError):
                continue
    rows.sort()
    return rows


def load_marks(path):
    """Retorna (janelas F2 {name:[t_ini,t_fim]}, bench_end, idle_start)."""
    progs = []  # (host_time, fase, idx, name)
    bench_end = idle_start = None
    with open(path, newline="") as fh:
        for d in csv.DictReader(fh):
            if d["kind"] == "bench_end":
                bench_end = float(d["host_time"]); continue
            if d["kind"] == "idle_start":
                idle_start = float(d["host_time"]); continue
            if d["kind"] != "progress":
                continue
            progs.append((float(d["host_time"]), int(d["fase"]), int(d["idx"]), d["name"]))
    progs.sort()
    f2 = [p for p in progs if p[1] == 2]
    janelas = {}
    for i, (ht, _, _, name) in enumerate(f2):
        t_fim = f2[i + 1][0] if i + 1 < len(f2) else None  # última: preenchida depois
        janelas[name] = [ht, t_fim]
    return janelas, bench_end, idle_start


def load_c6_times(path):
    """Retorna {(config, op): [média_por_tamanho_us, ...]}.

    Exclui o bloco de cauda (Type=TailFixed256) e agrega como MÉDIA DAS MÉDIAS
    por tamanho: com o N estratificado (ex.: ML-DSA Sign com 1000 amostras extras
    só em 256 B), juntar as amostras cruas faria a média do ML-DSA ser dominada
    por 256 B enquanto a do Falcon é uniforme nos 9 tamanhos — E_op não seria
    comparável entre esquemas. Cada tamanho pesa igual, independente do N.
    """
    per_size = defaultdict(lambda: defaultdict(list))  # (cfg,op) -> size -> [t]
    with open(path, newline="") as fh:
        for d in csv.DictReader(fh):
            try:
                t = int(d["Time_us"])
                size = int(d["StringSize"])
            except (ValueError, KeyError):
                continue
            if t <= 0 or d.get("Type") == "TailFixed256":
                continue
            per_size[(d["Config"], d["Operation"])][size].append(t)
    times = {}
    for key, sizes in per_size.items():
        times[key] = [statistics.fmean(v) for v in sizes.values()]
    return times


def mwh(power_mW, t_us):
    """E (mWh) = P (mW) * t (h)."""
    return power_mW * (t_us / 1e6 / 3600.0)


def percentile(data, p):
    """Percentil por interpolação linear."""
    s = sorted(data)
    if not s:
        return float("nan")
    if len(s) == 1:
        return s[0]
    k = (len(s) - 1) * (p / 100.0)
    f, c = math.floor(k), math.ceil(k)
    if f == c:
        return s[int(k)]
    return s[f] + (s[c] - s[f]) * (k - f)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("base", help="prefixo da captura (ex.: resultados_energia/energia_<ts>)")
    ap.add_argument("--idle-mw", type=float, default=None,
                    help="potência de idle (mW) p/ a métrica líquida; default = percentil 5 das amostras")
    args = ap.parse_args()

    base = args.base.rstrip("_")
    ina = load_ina(f"{base}_ina.csv")
    janelas, bench_end, idle_start = load_marks(f"{base}_marks.csv")
    times = load_c6_times(f"{base}_c6.csv")

    if not ina:
        print("Sem amostras de potência no INA.", file=sys.stderr); return 1

    # Fecha a janela da última config no fim do bench (não no idle pós-bench).
    t_fim_ultima = bench_end if bench_end else ina[-1][0]
    for name, w in janelas.items():
        if w[1] is None:
            w[1] = t_fim_ultima

    # Idle (mW): prioridade --idle-mw > janela medida pós-bench > percentil 5 (impreciso).
    if args.idle_mw is not None:
        idle, idle_src = args.idle_mw, "fornecido"
    elif idle_start is not None:
        idle_pots = [p for (ht, p) in ina if ht >= idle_start]
        if idle_pots:
            idle, idle_src = statistics.fmean(idle_pots), f"medido pós-bench (n={len(idle_pots)})"
        else:
            idle, idle_src = percentile([p for (_, p) in ina], 5), "estimado p5 (impreciso)"
    else:
        idle, idle_src = percentile([p for (_, p) in ina], 5), "estimado p5 (impreciso)"

    print(f"Amostras INA: {len(ina)} | configs F2: {len(janelas)} | "
          f"idle={idle:.1f} mW ({idle_src})\n")
    print("E_total = P_total × t ; E_líq = (P_total − idle) × t   [mWh]\n")
    hdr = (f"{'Config':<26} {'P_méd':>6} {'P_líq':>6} | "
           f"{'Ekg_tot':>8} {'Ekg_líq':>8} | {'Esg_tot':>8} {'Esg_líq':>8} | "
           f"{'Evf_tot':>8} {'Evf_líq':>8}")
    print(hdr); print("-" * len(hdr))

    out_rows = []
    for name in sorted(janelas):
        t0, t1 = janelas[name]
        pots = [p for (ht, p) in ina if t0 <= ht < t1]
        if not pots:
            print(f"{name:<26}  (sem amostras de potência na janela)")
            continue
        p_med = statistics.fmean(pots)
        p_liq = max(p_med - idle, 0.0)

        def e_op(op):
            ts = times.get((name, op), [])
            if not ts:
                return None, None, None
            t_med = statistics.fmean(ts)
            return t_med, mwh(p_med, t_med), mwh(p_liq, t_med)

        tk, ekt, ekl = e_op("KeyGen")
        tsg, est, esl = e_op("Sign")
        tv, evt, evl = e_op("Verify")
        g = lambda x: f"{x:.5f}" if x is not None else "   —   "
        print(f"{name:<26} {p_med:>6.1f} {p_liq:>6.1f} | "
              f"{g(ekt):>8} {g(ekl):>8} | {g(est):>8} {g(esl):>8} | "
              f"{g(evt):>8} {g(evl):>8}")
        out_rows.append({
            "Config": name, "N_pot": len(pots),
            "P_med_mW": round(p_med, 2), "P_liq_mW": round(p_liq, 2), "idle_mW": round(idle, 2),
            "t_keygen_us": round(tk, 1) if tk else "",
            "E_keygen_tot_mWh": round(ekt, 6) if ekt else "",
            "E_keygen_liq_mWh": round(ekl, 6) if ekl else "",
            "t_sign_us": round(tsg, 1) if tsg else "",
            "E_sign_tot_mWh": round(est, 6) if est else "",
            "E_sign_liq_mWh": round(esl, 6) if esl else "",
            "t_verify_us": round(tv, 1) if tv else "",
            "E_verify_tot_mWh": round(evt, 6) if evt else "",
            "E_verify_liq_mWh": round(evl, 6) if evl else "",
        })

    out_path = f"{base}_resultado.csv"
    if out_rows:
        with open(out_path, "w", newline="") as fh:
            w = csv.DictWriter(fh, fieldnames=list(out_rows[0].keys()))
            w.writeheader(); w.writerows(out_rows)
        print(f"\nResumo salvo em: {out_path}")
        print("Método: E = P × t (Lima 2025), P média da janela da Fase 2 por config.")
        print("E_total usa potência total (comparável ao Lima); E_líq desconta o idle "
              "(custo puro da cripto, robusto a offset de bancada/USB).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
