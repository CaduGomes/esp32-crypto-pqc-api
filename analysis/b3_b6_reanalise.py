"""Reference-size tables, energy, battery lifetime and per-cycle comparison with Nielsen et al.

Sources (the same as the paper's time, energy and lifetime tables):
  - PQC campaign:        resultados_energia/energia_20260624_085939_{c6,ina,marks}.csv, plus
                         energia_20260624_085939_resultado_tese.csv (earlier pooled pipeline output, cross-check only)
  - classical campaign:  resultados_energia/energia_20260623_124610_{c6,ina,marks}.csv

The script reproduces the energy method of `analyze_energia.py` (E = mean power of the
configuration's Phase 2 window x t_op), recomputes at the reference size (256 B), reimplements
the battery model and the per-cycle comparison with Nielsen et al. (2025).
Writes Markdown tables, LaTeX snippets (booktabs) and a figure to `out/`.

Usage: uv run --with pandas --with numpy --with matplotlib --with tabulate python analysis/b3_b6_reanalise.py
"""
from pathlib import Path

import matplotlib.pyplot as plt
import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parent
DATA = ROOT.parent / "resultados_energia"
OUT = ROOT / "out"
OUT.mkdir(exist_ok=True)

PQC = DATA / "energia_20260624_085939"
CLA = DATA / "energia_20260623_124610"
REF = 256          # reference size (bytes)
CLOCK_HZ = 160e6
RNG = np.random.default_rng(1)

# Reference categorical palette (same as b1_b2) and text tokens.
BLUE, ORANGE, AQUA = "#2a78d6", "#eb6834", "#1baf7a"
INK, INK2, GRID, SURFACE = "#0b0b0b", "#52514e", "#e4e3df", "#fcfcfb"
plt.rcParams.update({
    "figure.facecolor": SURFACE, "axes.facecolor": SURFACE,
    "axes.edgecolor": INK2, "axes.labelcolor": INK, "xtick.color": INK2, "ytick.color": INK2,
    "axes.spines.top": False, "axes.spines.right": False,
    "axes.grid": True, "grid.color": GRID, "grid.linewidth": 0.6,
    "font.size": 9, "lines.linewidth": 2,
})

NAMES = {
    "LIBOQS_ML_DSA_44": "ML-DSA-44", "LIBOQS_FALCON_512": "Falcon-512",
    "LIBOQS_SPHINCS_SHA2_128F": "SPHINCS+-128f", "LIBOQS_ML_DSA_65": "ML-DSA-65",
    "LIBOQS_ML_DSA_87": "ML-DSA-87", "LIBOQS_FALCON_1024": "Falcon-1024",
    "MBEDTLS_RSA_2048_SHA256": "RSA-2048", "WOLFSSL_LIB_ECDSA_P256_SHA256": "ECDSA P-256",
    "WOLFSSL_LIB_EDDSA_25519": "Ed25519", "MBEDTLS_ECDSA_P256_SHA256": "ECDSA P-256 (mbedTLS)",
    "MICROECC_LIB_ECDSA_P256_SHA256": "ECDSA P-256 (micro-ecc)",
}
L1 = ["ML-DSA-44", "Falcon-512", "SPHINCS+-128f"]
EXPL = ["ML-DSA-65", "ML-DSA-87", "Falcon-1024"]
CLASSICAL = ["RSA-2048", "ECDSA P-256", "Ed25519"]
CLASSICAL_EXTRA = ["ECDSA P-256 (mbedTLS)", "ECDSA P-256 (micro-ecc)"]
OPS = ["KeyGen", "Sign", "Verify"]
SIZES = [32, 64, 128, 256, 512, 1024, 2048, 4096, 8192]

# Values printed in the thesis (pooled energy and lifetime tables of an earlier pipeline version), for cross-checking.
PAPER_T3_MJ = {  # energy table: total energy per operation (mJ)
    "ML-DSA-44": (42.5, 90.7, 46.4), "Falcon-512": (1245.6, 72.7, 10.4),
    "SPHINCS+-128f": (31.6, 738.0, 44.3)}
PAPER_T7 = {"Falcon-512": (29.9, 187.8), "ML-DSA-44": (37.1, 151.1), "SPHINCS+-128f": (295.6, 19.0)}


# ---------------------------------------------------------------- utilities
def boot(x, stat, n=10_000):
    """95% CI by percentile bootstrap (10,000 resamples)."""
    x = np.asarray(x, float)
    idx = RNG.integers(0, len(x), (n, len(x)))
    return np.percentile(stat(x[idx], axis=1), [2.5, 97.5])


def pct(q):
    return lambda a, axis: np.percentile(a, q, axis=axis)


def stats(t_us, tail=False):
    """Statistics in ms; p95/p99 with CI only when `tail` (randomized operations)."""
    x = np.asarray(t_us, float) / 1e3
    r = {"n": len(x), "mean": x.mean(), "cv": 100 * x.std(ddof=1) / x.mean() if len(x) > 1 else np.nan,
         "median": np.median(x)}
    r["ci_lo"], r["ci_hi"] = boot(x, np.mean)
    for q in (95, 99):
        r[f"p{q}"] = np.percentile(x, q)
        if tail:
            r[f"p{q}_lo"], r[f"p{q}_hi"] = boot(x, pct(q))
    return r


def load_c6(base):
    d = pd.read_csv(f"{base}_c6.csv")
    d["Scheme"] = d.Config.map(NAMES).fillna(d.Config)
    return d


def fmt(v, nd=1):
    return f"{v:,.{nd}f}".replace(",", "{,}") if abs(v) >= 10000 else f"{v:.{nd}f}"


def months_fmt(m):
    """Months rounded to the precision the model supports; above 5 years the model is not valid
    (battery self-discharge and shelf life dominate), so only the bound is reported."""
    if m >= 60:
        return "$>$60"
    return f"{m:.1f}" if m < 10 else f"{m:.0f}"


# Column labels for the Markdown output only (the CSV files keep the original identifiers).
COL = {
    "esquema": "scheme", "op": "op", "aleat": "randomized", "campanha": "campaign",
    "n_tabela2": "n_pooled", "media_tabela2": "mean_pooled", "media_256B": "mean_256B", "dif_pct": "diff_pct",
    "ic95_media": "ci95_mean", "p95_ic": "p95_ci", "p99_ic": "p99_ci",
    "n_amostras": "n_samples", "fracao_ativa": "active_fraction", "frac_idle": "frac_idle",
    "t_resultado_ms": "t_resultado_ms", "t_pool_ms": "t_pool_ms", "t_mediadasmedias_ms": "t_meanofmeans_ms",
    "E_resultado_mJ": "E_resultado_mJ", "E_recalc_pool_mJ": "E_recalc_pool_mJ",
    "P_resultado": "P_resultado", "P_recalc": "P_recalc",
    "P_janela_mW": "P_window_mW", "amostras_por_op": "samples_per_op", "periodo_INA_ms": "INA_period_ms",
    "t_ref_ms": "t_ref_ms", "E_tot_ref_mJ": "E_tot_ref_mJ", "E_liq_ref_mJ": "E_net_ref_mJ",
    "E_tot_ref_lo": "E_tot_ref_lo", "E_tot_ref_hi": "E_tot_ref_hi", "E_tot_pool_mJ": "E_tot_pool_mJ",
    "E_liq_pool_mJ": "E_net_pool_mJ", "E_tot_p90_mJ": "E_tot_p90_mJ",
    "config": "config", "dur_s": "dur_s", "P_med": "P_mean", "P_p10": "P_p10", "P_p50": "P_p50", "P_p90": "P_p90",
    "E_sign_mJ": "E_sign_mJ", "E_dia": "E_day", "dias": "days", "meses": "months", "paper_E_dia": "thesis_E_day",
    "paper_dias": "thesis_days",
    "E_sign_mJ_total": "E_sign_mJ_total", "E_sign_mJ_net": "E_sign_mJ_net",
    "E_dia_total": "E_day_total", "E_dia_net": "E_day_net", "dias_total": "days_total",
    "dias_net": "days_net", "meses_total": "months_total", "meses_net": "months_net",
    "amostra": "sample", "Nielsen_Mciclos": "Nielsen_Mcycles", "nossa_ms": "ours_ms",
    "nossos_Mciclos": "ours_Mcycles", "razao": "ratio", "razao_ic_lo": "ratio_ci_lo", "razao_ic_hi": "ratio_ci_hi",
    "razao_tempo": "time_ratio",
}


def md(df, index=False, **kw):
    df = df.rename(columns=lambda c: COL.get(c, c))
    df.index.names = [COL.get(n, n) for n in df.index.names]
    return df.to_markdown(index=index, **kw)


pqc, cla = load_c6(PQC), load_c6(CLA)
lines = ["# B3 to B6: re-analysis (reference size, energy, battery lifetime, Nielsen)\n",
         f"Sources: `{PQC.name}_*` (PQC) and `{CLA.name}_*` (classical). Reference size: {REF} B.\n"]

# ------------------------------------------------------------------ B3: time
# Sample selection at the reference size.
def select(d, scheme, op):
    g = d[(d.Scheme == scheme) & (d.Operation == op)]
    if op == "KeyGen":
        return g
    if scheme.startswith("ML-DSA") and op == "Sign":
        return g[g.Type == "TailFixed256"]       # 1000 fixed signatures at 256 B
    return g[g.StringSize == REF]


rows = []
for d, schemes in [(pqc, L1 + EXPL), (cla, CLASSICAL + CLASSICAL_EXTRA)]:
    for s in schemes:
        for op in OPS:
            g = select(d, s, op)
            # Tail (p95/p99 with CI): the paper's randomized operations.
            tail = (op == "Sign" and s.startswith("ML-DSA")) or (op == "KeyGen" and s.startswith("Falcon"))
            rows.append({"esquema": s, "op": op, "aleat": tail, **stats(g.Time_us, tail)})
ref = pd.DataFrame(rows)
ref.to_csv(OUT / "b3_ref256.csv", index=False)

show = ref.copy()
for q in (95, 99):
    show[f"p{q}_ic"] = [f"[{a:.0f}, {b:.0f}]" if t else "" for a, b, t in
                        zip(show[f"p{q}_lo"], show[f"p{q}_hi"], show.aleat)]
show["ic95_media"] = [f"[{a:.1f}, {b:.1f}]" for a, b in zip(show.ci_lo, show.ci_hi)]
lines += [f"## B3: time at the reference size ({REF} B), ms\n",
          "ML-DSA Sign comes from the TailFixed256 block (n = 1000). Classical: n = 10 per operation "
          "(a bootstrap CI with n = 10 is only indicative). p95/p99 with CI only for randomized operations.\n",
          md(show[["esquema", "op", "n", "mean", "ic95_media", "cv", "median", "p95", "p95_ic", "p99", "p99_ic"]],
             floatfmt=".1f"), ""]

# Comparison: pooled time table x reference size, for the Level 1 schemes only.
pooled = []
for s in L1:
    for op in OPS:
        g = pqc[(pqc.Scheme == s) & (pqc.Operation == op)]
        r = ref[(ref.esquema == s) & (ref.op == op)].iloc[0]
        pooled.append({"esquema": s, "op": op, "n_tabela2": len(g), "media_tabela2": g.Time_us.mean() / 1e3,
                       "media_256B": r["mean"], "dif_pct": 100 * (r["mean"] / (g.Time_us.mean() / 1e3) - 1)})
lines += ["## B3: pooled samples (time table) x reference size\n",
          md(pd.DataFrame(pooled), floatfmt=".1f"), ""]

# First call x remaining calls in the classical schemes (n = 10 per size = 1 First + 9 Subsequent).
fs = (cla[(cla.StringSize == REF) & cla.Operation.isin(["Sign", "Verify"])]
      .groupby(["Scheme", "Operation", "Type"]).Time_us.mean().unstack() / 1e3)
lines += ["## Classical: first call (First) x subsequent calls at 256 B, ms\n", md(fs, index=True, floatfmt=".2f"), ""]

# Per-size table (appendix): mean and CI.
rows = []
for d, schemes in [(pqc, L1 + EXPL), (cla, CLASSICAL)]:
    for s in schemes:
        for op in ("Sign", "Verify"):
            for size in SIZES:
                g = d[(d.Scheme == s) & (d.Operation == op) & (d.StringSize == size) & (d.Type != "TailFixed256")]
                r = stats(g.Time_us)
                rows.append({"esquema": s, "op": op, "size": size, "n": r["n"], "mean": r["mean"],
                             "ci_lo": r["ci_lo"], "ci_hi": r["ci_hi"], "cv": r["cv"]})
per = pd.DataFrame(rows)
per.to_csv(OUT / "b3_por_tamanho.csv", index=False)
for op in ("Sign", "Verify"):
    w = per[per.op == op].pivot(index="esquema", columns="size", values="mean")
    w = w.loc[[s for s in L1 + EXPL + CLASSICAL]]
    lines += [f"## Appendix: mean {op} time by message size (ms)\n", md(w, index=True, floatfmt=".1f"), ""]
    c = per[per.op == op].pivot(index="esquema", columns="size", values="cv").loc[w.index]
    lines += [f"CV (%) of {op} by message size:\n", md(c, index=True, floatfmt=".1f"), ""]


# ---------------------------------------------------------- LaTeX snippets (B3)
def tex(name, body):
    (OUT / name).write_text(body)


def row_time(s):
    k = ref[(ref.esquema == s) & (ref.op == "KeyGen")].iloc[0]
    g = ref[(ref.esquema == s) & (ref.op == "Sign")].iloc[0]
    v = ref[(ref.esquema == s) & (ref.op == "Verify")].iloc[0]
    kp = lambda r, q: fmt(r[f"p{q}"]) if r["n"] >= 100 else "--"   # percentiles only with large N
    sg = lambda r, q: fmt(r[f"p{q}"]) if r["n"] >= 100 else "--"
    # CI and CV with enough decimals not to collapse (SPHINCS+: CI < 0.01 ms, CV ~0.0002%).
    w = g['ci_hi'] - g['ci_lo']
    nd = 1 if w >= 0.1 else 2 if w >= 0.01 else 3
    cv = g['cv']
    cvs = "$<$0.01\\%" if cv < 0.01 else (f"{cv:.2f}\\%" if cv < 1 else f"{cv:.1f}\\%")
    return (f"        {s.replace('SPHINCS+', chr(92) + 'sphincs{}')}" +
            f" & {fmt(k['mean'])} & {kp(k, 95)} & {kp(k, 99)} & {fmt(g['mean'])} & [{fmt(g['ci_lo'], nd)}, {fmt(g['ci_hi'], nd)}] & "
            f"{cvs} & {sg(g, 95)} & {sg(g, 99)} & {fmt(v['mean'])} \\\\")


hdr2 = r"""% LaTeX version of the paper's time table (tab:time). Generated by analysis/b3_b6_reanalise.py
\begin{table*}[t]
    \centering
    \caption{Execution time on the ESP32-C6 at 160~MHz (ms), for a 256-byte message. ML-DSA signing uses the 1000-signature fixed-size block; Falcon key generation uses 1000 runs; the remaining cells use 30 runs. Percentiles are reported only for the randomized operations with enough samples. CI: 95\% bootstrap confidence interval of the mean; CV: coefficient of variation.}
    \label{tab:time}
    \small
    \begin{tabular}{lrrrrrrrrr}
        \toprule
        & \multicolumn{3}{c}{\textbf{KeyGen}} & \multicolumn{5}{c}{\textbf{Sign}} & \textbf{Verify} \\
        \cmidrule(lr){2-4}\cmidrule(lr){5-9}
        \textbf{Scheme} & \textbf{mean} & \textbf{p95} & \textbf{p99} & \textbf{mean} & \textbf{95\% CI} & \textbf{CV} & \textbf{p95} & \textbf{p99} & \textbf{mean} \\
        \midrule
"""
tex("tab_tempo_ref.tex", hdr2 + "\n".join(row_time(s) for s in L1) +
    "\n        \\bottomrule\n    \\end{tabular}\n\\end{table*}\n")

hdr8 = r"""% Higher security levels (exploratory rows of the time table). Generated by analysis/b3_b6_reanalise.py
\begin{table}[t]
    \centering
    \caption{Exploratory results for higher security levels (ms, 256-byte message). ML-DSA signing: 1000 runs; Falcon-1024 key generation: 1000 runs; other cells: 30 runs.}
    \label{tab:scaling}
    \small
    \begin{tabular}{lrrrr}
        \toprule
        \textbf{Scheme} & \textbf{KeyGen} & \textbf{Sign} & \textbf{Verify} & \textbf{Sig. (B)} \\
        \midrule
"""
SIGB = {"ML-DSA-65": 3309, "ML-DSA-87": 4627, "Falcon-1024": 1462}
body = ""
for s in EXPL:
    m = {op: ref[(ref.esquema == s) & (ref.op == op)].iloc[0]["mean"] for op in OPS}
    body += f"        {s} & {fmt(m['KeyGen'])} & {fmt(m['Sign'])} & {fmt(m['Verify'])} & {SIGB[s]} \\\\\n"
tex("tab_escala_ref.tex", hdr8 + body + "        \\bottomrule\n    \\end{tabular}\n\\end{table}\n")

# Tail with CI (ML-DSA Sign and Falcon KeyGen), for the "Tail latency" text.
tl = ref[ref.aleat].copy()
tl["linha"] = [f"{r.esquema} {r.op}: p95 {r.p95:.0f} [{r.p95_lo:.0f}, {r.p95_hi:.0f}] ms, "
               f"p99 {r.p99:.0f} [{r.p99_lo:.0f}, {r.p99_hi:.0f}] ms" for r in tl.itertuples()]
lines += ["## Tail of the randomized operations (95% bootstrap CI of the percentiles)\n",
          "\n".join(f"- {x}" for x in tl.linha), ""]

# Per-size appendix in LaTeX (means; the CIs are in b3_por_tamanho.csv).
def per_tex(op, schemes, cap, label):
    w = per[per.op == op].pivot(index="esquema", columns="size", values="mean")
    head = " & ".join(f"\\textbf{{{s}}}" for s in SIZES)
    b = ""
    for s in schemes:
        b += f"        {s.replace('SPHINCS+', chr(92) + 'sphincs{}')} & " + " & ".join(fmt(w.loc[s, z]) for z in SIZES) + " \\\\\n"
    return (f"\\begin{{table*}}[t]\n    \\centering\n    \\caption{{{cap}}}\n    \\label{{{label}}}\n    \\small\n"
            f"    \\begin{{tabular}}{{l{'r' * len(SIZES)}}}\n        \\toprule\n        \\textbf{{Scheme}} & {head} \\\\\n"
            f"        \\midrule\n{b}        \\bottomrule\n    \\end{{tabular}}\n\\end{{table*}}\n")


tex("tab_apendice_por_tamanho.tex",
    "% Appendix: mean by message size (bytes, columns). Generated by analysis/b3_b6_reanalise.py\n" +
    per_tex("Sign", L1 + EXPL + CLASSICAL,
            "Mean signing time (ms) by message size. ML-DSA: 100 runs per size from the size sweep (the 1000-signature fixed block at 256~B, used in Table~\\ref{tab:time}, is excluded here); Falcon, \\sphincs{}: 30; classical: 10. 95\\% CIs are in the data release.",
            "tab:app_sign") + "\n" +
    per_tex("Verify", L1 + EXPL + CLASSICAL,
            "Mean verification time (ms) by message size (30 runs per size for post-quantum schemes, 10 for classical).",
            "tab:app_verify"))

# ------------------------------------------------------- energy: pipeline
def window_power(base):
    """Reproduces analyze_energia.py: mean P per Phase 2 window of each config."""
    ina = pd.read_csv(f"{base}_ina.csv").sort_values("host_time")
    mk = pd.read_csv(f"{base}_marks.csv")
    p2 = mk[(mk.kind == "progress") & (mk.fase == 2)].sort_values("host_time")
    t_end = mk[mk.kind == "bench_end"].host_time.iloc[0]
    idle_start = mk[mk.kind == "idle_start"].host_time.iloc[0]
    idle = ina[ina.host_time >= idle_start].power_mW.mean()
    ht = ina.host_time.to_numpy()
    edges = list(p2.host_time) + [t_end]
    out = {}
    dt_ms = np.median(np.diff(ina.ts_ms.to_numpy()))
    for k, name in enumerate(p2.name):
        w = ina[(ht >= edges[k]) & (ht < edges[k + 1])].power_mW
        out[name] = {"dur_s": edges[k + 1] - edges[k], "n_amostras": len(w), "P_med": w.mean(),
                     "P_p10": w.quantile(.1), "P_p50": w.median(), "P_p90": w.quantile(.9),
                     "frac_idle": (w < idle + 5).mean()}
    period = (ina.host_time.iloc[-1] - ina.host_time.iloc[0]) / (len(ina) - 1) * 1e3
    return out, idle, period, dt_ms


def energy_table(d, base, schemes, label):
    win, idle, period, dt_ms = window_power(base)
    inv = {v: k for k, v in NAMES.items()}
    rows = []
    for s in schemes:
        w = win[inv[s]]
        for op in OPS:
            gall = d[(d.Scheme == s) & (d.Operation == op)]
            g = select(d, s, op)
            t_ref = g.Time_us.mean() / 1e3                       # ms at the reference size
            t_pool = gall.Time_us.mean() / 1e3                   # pooled ms (as in resultado_tese.csv)
            sub = gall[gall.Type != "TailFixed256"]
            t_mm = sub.groupby("StringSize").Time_us.mean().mean() / 1e3   # mean of means, without the tail block
            P, Pn = w["P_med"], max(w["P_med"] - idle, 0)
            r = {"campanha": label, "esquema": s, "op": op, "P_janela_mW": P, "idle_mW": idle,
                 "t_ref_ms": t_ref, "t_pool_ms": t_pool, "t_mm_ms": t_mm,
                 "E_tot_ref_mJ": P * t_ref / 1e3, "E_liq_ref_mJ": Pn * t_ref / 1e3,
                 "E_tot_pool_mJ": P * t_pool / 1e3, "E_liq_pool_mJ": Pn * t_pool / 1e3,
                 "E_tot_mm_mJ": P * t_mm / 1e3,
                 "E_tot_p90_mJ": w["P_p90"] * t_ref / 1e3,   # sensitivity: high window power
                 "amostras_por_op": t_ref / period, "periodo_INA_ms": period}
            ci = boot(g.Time_us.to_numpy(float) / 1e3, np.mean)
            r["E_tot_ref_lo"], r["E_tot_ref_hi"] = P * ci[0] / 1e3, P * ci[1] / 1e3
            rows.append(r)
    return pd.DataFrame(rows), win, idle, period, dt_ms


ep, winp, idle_p, per_p, dtp = energy_table(pqc, PQC, L1 + EXPL, "PQC")
ec, winc, idle_c, per_c, dtc = energy_table(cla, CLA, CLASSICAL + CLASSICAL_EXTRA, "classical")
en = pd.concat([ep, ec], ignore_index=True)
en.to_csv(OUT / "b3_energia_ref256.csv", index=False)

# Cross-check with the thesis version of resultado.csv (PQC campaign, pooled times), which fed the thesis energy table.
res = pd.read_csv(f"{PQC}_resultado_tese.csv")
res["esquema"] = res.Config.map(NAMES)
chk = []
for r in res.itertuples():
    for op, col_t, col_e in [("KeyGen", r.t_keygen_us, r.E_keygen_tot_mWh), ("Sign", r.t_sign_us, r.E_sign_tot_mWh),
                             ("Verify", r.t_verify_us, r.E_verify_tot_mWh)]:
        e = ep[(ep.esquema == r.esquema) & (ep.op == op)].iloc[0]
        chk.append({"esquema": r.esquema, "op": op, "t_resultado_ms": col_t / 1e3, "t_pool_ms": e.t_pool_ms,
                    "t_mediadasmedias_ms": e.t_mm_ms, "E_resultado_mJ": col_e * 3600, "E_recalc_pool_mJ": e.E_tot_pool_mJ,
                    "P_resultado": r.P_med_mW, "P_recalc": e.P_janela_mW})
chk = pd.DataFrame(chk)

lines += ["## Energy: how the pipeline computes it\n",
          "`analyze_energia.py` does NOT integrate power per operation. For each configuration it takes the "
          "mean power of all INA226 samples between the marker `progress fase=2 idx=k` and the next "
          "marker (the whole configuration window: KeyGen, Sign and Verify, from 22 min to 4.6 h "
          "for PQC), and multiplies it by a mean operation time measured by the C6 itself: "
          "E_op = P_window x t_op, E_net = (P_window - P_idle) x t_op. The same P_window applies to the three "
          "operations of the configuration. Per-operation windows (start and end instants of each Sign) "
          "do not exist in the data: `marks.csv` only has per-configuration and keygen markers.\n",
          f"Actual period of the INA226 samples: {per_p:.1f} ms (PQC) and {per_c:.1f} ms (classical), "
          f"median of `ts_ms`: {dtp:.0f} and {dtc:.0f} ms. Idle measured after the bench: {idle_p:.2f} mW (PQC) and "
          f"{idle_c:.2f} mW (classical).\n"]
wt = pd.DataFrame([{"campanha": "PQC", "config": NAMES[k], **v} for k, v in winp.items()] +
                  [{"campanha": "classical", "config": NAMES[k], **v} for k, v in winc.items()])
act = []
for d, win, camp in [(pqc, winp, "PQC"), (cla, winc, "classical")]:
    for k, v in win.items():
        act.append(d[d.Config == k].Time_us.sum() / 1e6 / v["dur_s"])
wt["fracao_ativa"] = act
lines += ["### Phase 2 windows\n",
          "`active_fraction` = sum of the times of all iterations / window duration. In the classical runs the "
          "window contains time outside the timed operations (serial logging, pauses, key restart), "
          "and only ~2% of the samples are near idle, so the time outside the operation is not idle: the "
          "mean window power mixes the operation with that time.\n",
          md(wt, floatfmt=".2f"), ""]
lines += ["### Cross-check with `resultado_tese.csv` (source of the thesis energy table)\n",
          "`t_resultado_ms` matches `t_pool_ms` (mean of all rows, including the ML-DSA "
          "tail block). The current `analyze_energia.py` would use `t_meanofmeans_ms` (without the tail block); "
          "`resultado_tese.csv` was generated by an earlier version. Hence the thesis energy table is POOLED across sizes "
          "and, for ML-DSA Sign, dominated by the 1000 samples at 256 B. The paper uses the 256 B values below.\n",
          md(chk, floatfmt=".3f"), ""]

t3 = []
for s in L1:
    pe = [ep[(ep.esquema == s) & (ep.op == op)].iloc[0] for op in OPS]
    t3.append({"esquema": s, **{f"thesis_{op}": v for op, v in zip(OPS, PAPER_T3_MJ[s])},
               **{f"recalc_{op}": e.E_tot_pool_mJ for op, e in zip(OPS, pe)}})
lines += ["### Thesis energy table x pooled recomputation (mJ)\n", md(pd.DataFrame(t3), floatfmt=".1f"), ""]

# Energy at the reference size.
cols = ["esquema", "op", "P_janela_mW", "t_ref_ms", "amostras_por_op", "E_tot_ref_mJ", "E_liq_ref_mJ",
        "E_tot_ref_lo", "E_tot_ref_hi", "E_tot_pool_mJ", "E_liq_pool_mJ"]
lines += [f"## Energy per operation at {REF} B (mJ; 1 mWh = 3.6 J)\n",
          "`samples_per_op` = t_op / INA226 period. Values < 1 mean the operation is shorter than one "
          "sample. CI: bootstrap of the time, with P_window fixed (the uncertainty of P is not included).\n",
          md(en[en.campanha == "PQC"][cols], floatfmt=".2f"), ""]
cc = cols + ["E_tot_p90_mJ"]
lines += ["## B5: energy of the classical operations at 256 B (mJ)\n",
          "`E_tot_p90_mJ` uses the 90th percentile of the window samples as active power (sensitivity: "
          "a plausible upper bound, because the mean window P includes time outside the operations).\n",
          md(en[en.campanha == "classical"][cc], floatfmt=".2f"), ""]

short = en[(en.amostras_por_op < 1)][["campanha", "esquema", "op", "t_ref_ms", "amostras_por_op"]]
marg = en[(en.amostras_por_op >= 1) & (en.amostras_por_op < 3)][["campanha", "esquema", "op", "t_ref_ms", "amostras_por_op"]]
lines += ["### Operations shorter than one INA226 sample (< 1 sample)\n", md(short, floatfmt=".2f"), "",
          "### Operations with 1 to 3 samples (marginal resolution)\n", md(marg, floatfmt=".2f"), ""]

# Ed25519: where "0.001 mWh" and "1.6 mWh/day" come from.
w_ed = winc["WOLFSSL_LIB_EDDSA_25519"]["P_med"]
t_ed_8k = cla[(cla.Scheme == "Ed25519") & (cla.Operation == "Sign") & (cla.StringSize == 8192)].Time_us.mean() / 1e3
t_ed_pool = cla[(cla.Scheme == "Ed25519") & (cla.Operation == "Sign")].Time_us.mean() / 1e3
ed = ec[(ec.esquema == "Ed25519") & (ec.op == "Sign")].iloc[0]
lines += ["### Ed25519 Sign: origin of '0.001 mWh (3.6 mJ)' and '1.6 mWh/day'\n",
          f"P_window = {w_ed:.1f} mW. Sign at 8192 B = {t_ed_8k:.2f} ms (this is the N = 10 of `relatorio.md`, which lists "
          f"only the last size): E = {w_ed * t_ed_8k / 3.6e6:.5f} mWh = {w_ed * t_ed_8k / 1e3:.2f} mJ; x1440 = "
          f"{w_ed * t_ed_8k / 3.6e6 * 1440:.2f} mWh/day. This is the origin of the '1.6 mWh/day' quoted in the thesis. With the mean over the "
          f"nine sizes ({t_ed_pool:.2f} ms, the classical-table value): {w_ed * t_ed_pool / 3.6e6:.5f} mWh = "
          f"{w_ed * t_ed_pool / 1e3:.2f} mJ. At 256 B: {ed.E_tot_ref_mJ:.2f} mJ total, {ed.E_liq_ref_mJ:.2f} mJ net "
          f"({ed.E_tot_ref_mJ / 3.6e3 * 1440:.2f} and {ed.E_liq_ref_mJ / 3.6e3 * 1440:.2f} mWh/day at 1440 signatures).\n"]

# Energy table (LaTeX): total and net at 256 B, PQC L1 + classical.
def e_cell(r, key):
    return fmt(r[key], 1 if r[key] >= 10 else 2)

dag = lambda r: "$^\\dagger$" if r.amostras_por_op < 1 else ""
body = ""
for group, schemes, d in [("Classical", CLASSICAL, ec), ("Post-quantum", L1, ep)]:
    body += f"        \\multicolumn{{7}}{{l}}{{\\emph{{{group}}}}} \\\\\n"
    for s in schemes:
        cells = []
        for op in OPS:
            r = d[(d.esquema == s) & (d.op == op)].iloc[0]
            cells += [e_cell(r, "E_tot_ref_mJ") + dag(r), e_cell(r, "E_liq_ref_mJ")]
        body += f"        \\quad {s.replace('SPHINCS+', chr(92) + 'sphincs{}')} & " + " & ".join(cells) + " \\\\\n"
    if group == "Classical":
        body += "        \\midrule\n"
tex("tab_energia_ref.tex", r"""% LaTeX version of the paper's energy table (tab:energy), with the classical schemes (B5). Generated by analysis/b3_b6_reanalise.py
\begin{table}[t]
    \centering
    \caption{Energy per operation for a 256-byte message (mJ), total and net of idle power. Energy is the window-average power of each configuration times the mean operation time. $^\dagger$: operation shorter than one INA226 sample (about 35~ms), so its energy is not independently resolved.}
    \label{tab:energy}
    \small
    \setlength{\tabcolsep}{3.5pt}
    \begin{tabular}{lrrrrrr}
        \toprule
        & \multicolumn{2}{c}{\textbf{KeyGen}} & \multicolumn{2}{c}{\textbf{Sign}} & \multicolumn{2}{c}{\textbf{Verify}} \\
        \cmidrule(lr){2-3}\cmidrule(lr){4-5}\cmidrule(lr){6-7}
        \textbf{Scheme} & \textbf{total} & \textbf{net} & \textbf{total} & \textbf{net} & \textbf{total} & \textbf{net} \\
        \midrule
""" + body + "        \\bottomrule\n    \\end{tabular}\n\\end{table}\n")

# --------------------------------------------------------------- B4: battery
N_DAY, CAP_MAH, V, EFF, I_SLEEP_UA, DPM = 1440, 2000, 3.3, 0.85, 10.0, 365.25 / 12
CAP_MWH = CAP_MAH * V * EFF
P_SLEEP = I_SLEEP_UA * 1e-3 * V    # mW


def lifetime(e_event_mj, t_op_ms, e_wake_mj=0.0):
    """Lifetime-table model (autonomia.py): active energy per day + sleep for the rest of the day."""
    e_act_day = (e_event_mj + e_wake_mj) / 3600.0 * N_DAY            # mWh/day
    t_act_h = t_op_ms / 1e3 * N_DAY / 3600.0
    e_sleep_day = P_SLEEP * max(24.0 - t_act_h, 0.0)
    e_day = e_act_day + e_sleep_day
    days = CAP_MWH / e_day
    return {"E_ativa_dia": e_act_day, "E_sono_dia": e_sleep_day, "E_dia": e_day, "dias": days, "meses": days / DPM}


# (a) reproduction of the thesis lifetime table with the pooled energy of resultado_tese.csv.
rep = []
for s in L1:
    r = ep[(ep.esquema == s) & (ep.op == "Sign")].iloc[0]
    # the thesis lifetime table uses E_sign_tot (mWh) from resultado_tese.csv and t_sign from the same file
    row = res[res.esquema == s].iloc[0]
    lt = lifetime(row.E_sign_tot_mWh * 3600, row.t_sign_us / 1e3)
    rep.append({"esquema": s, "E_dia": lt["E_dia"], "dias": lt["dias"], "meses": lt["meses"],
                "paper_E_dia": PAPER_T7[s][0], "paper_dias": PAPER_T7[s][1]})
lines += ["## B4: reproduction of the thesis lifetime table (pooled)\n",
          f"Usable capacity {CAP_MWH:.0f} mWh; sleep {P_SLEEP * 1e3:.0f} uW ({I_SLEEP_UA:.0f} uA x {V} V); "
          f"{N_DAY} signatures/day; month = {DPM:.2f} days. Active energy = E_sign_tot from `resultado_tese.csv` (pooled).\n",
          md(pd.DataFrame(rep), floatfmt=".1f"), ""]

# (b) variants: total and net at 256 B, with classical schemes and E_wake.
life_schemes = [("Ed25519", ec), ("ECDSA P-256", ec), ("RSA-2048", ec),
                ("Falcon-512", ep), ("ML-DSA-44", ep), ("SPHINCS+-128f", ep), ("ML-DSA-65", ep), ("ML-DSA-87", ep),
                ("Falcon-1024", ep)]
WAKES = [0, 5, 20, 50]
lrows = []
for s, d in life_schemes:
    r = d[(d.esquema == s) & (d.op == "Sign")].iloc[0]
    for kind, e in [("total", r.E_tot_ref_mJ), ("net", r.E_liq_ref_mJ)]:
        for w in WAKES:
            lt = lifetime(e, r.t_ref_ms, w)
            lrows.append({"esquema": s, "energia": kind, "E_sign_mJ": e, "E_wake_mJ": w, **lt})
life = pd.DataFrame(lrows)
life.to_csv(OUT / "b4_vida_util.csv", index=False)

base = life[life.E_wake_mJ == 0].pivot(index="esquema", columns="energia", values=["E_sign_mJ", "E_dia", "dias", "meses"])
base = base.loc[[s for s, _ in life_schemes]]
base.columns = [f"{a}_{b}" for a, b in base.columns]
lines += [f"## B4: battery lifetime at {REF} B, without wake-up cost (E_wake = 0)\n",
          "Total energy includes the board's 81.7 mW idle; net is the excess over idle. Sleep "
          "uses 33 uW in both cases. The real bounds lie between the two, because the board idle mixes "
          "chip consumption (idle CPU at 160 MHz) with board consumption (regulator, USB bridge, LED).\n",
          md(base.reset_index(), floatfmt=".1f"), ""]
sens = life.pivot_table(index=["esquema", "energia"], columns="E_wake_mJ", values="meses")
sens = sens.loc[[(s, k) for s, _ in life_schemes for k in ("total", "net")]]
lines += ["## B4: sensitivity to the wake-up cost E_wake (months)\n",
          "E_wake is an ASSUMPTION (not measured). 5, 20 and 50 mJ are plausible values "
          "for an ESP32-C6 boot without radio, with Wi-Fi/BLE, or with context restore; they should be "
          "replaced by measurements.\n", md(sens, index=True, floatfmt=".1f"), ""]
# LaTeX snippet of the lifetime table.
body = ""
for s, d in life_schemes[:6]:
    r = d[(d.esquema == s) & (d.op == "Sign")].iloc[0]
    lt = {k: life[(life.esquema == s) & (life.energia == k) & (life.E_wake_mJ == 0)].iloc[0] for k in ("total", "net")}
    mark = "\\sphincs{}-128f" if s.startswith("SPHINCS") else s
    body += (f"        {mark} & {fmt(r.E_tot_ref_mJ, 1)} & {fmt(r.E_liq_ref_mJ, 1)} & "
             f"{months_fmt(lt['total'].meses)} & {months_fmt(lt['net'].meses)} \\\\\n")
    if s == "Ed25519":
        pass
tex("tab_vida_util.tex", r"""% LaTeX version of the paper's lifetime table (tab:lifetime). Generated by analysis/b3_b6_reanalise.py
\begin{table}[t]
    \centering
    \caption{Estimated battery lifetime (months) for one signature per minute, 256-byte message, no radio and no wake-up cost. Total energy includes the idle draw of the development board (about 82~mW) and is an upper bound on the cost of a signature; net energy subtracts it and is a lower bound. The chip-level cost lies in between. Sleep is modeled as 10~$\mu$A at 3.3~V (an assumption); 5610~mWh usable. Values above 60 months are shown as a bound, because battery self-discharge and shelf life are not modeled.}
    \label{tab:lifetime}
    \small
    \begin{tabular}{lrrrr}
        \toprule
        & \multicolumn{2}{c}{\textbf{Energy/signature (mJ)}} & \multicolumn{2}{c}{\textbf{Lifetime (months)}} \\
        \cmidrule(lr){2-3}\cmidrule(lr){4-5}
        \textbf{Scheme} & \textbf{total} & \textbf{net} & \textbf{total} & \textbf{net} \\
        \midrule
""" + body + "        \\bottomrule\n    \\end{tabular}\n\\end{table}\n")

body = ""
for s, d in life_schemes[:6]:
    cells = []
    for k in ("total", "net"):
        for w in WAKES:
            m = life[(life.esquema == s) & (life.energia == k) & (life.E_wake_mJ == w)].iloc[0].meses
            cells.append(months_fmt(m))
    mark = "\\sphincs{}-128f" if s.startswith("SPHINCS") else s
    body += f"        {mark} & " + " & ".join(cells) + " \\\\\n"
tex("tab_vida_util_ewake.tex", r"""% Sensitivity to the wake-up cost (assumed values, not measured). Generated by analysis/b3_b6_reanalise.py
\begin{table}[t]
    \centering
    \caption{Battery lifetime (months) as a function of an assumed wake-up energy $E_\mathrm{wake}$ per event (mJ). The values 5, 20 and 50~mJ are assumptions, not measurements.}
    \label{tab:lifetime_wake}
    \small
    \setlength{\tabcolsep}{3.5pt}
    \begin{tabular}{lrrrrrrrr}
        \toprule
        & \multicolumn{4}{c}{\textbf{Total energy}} & \multicolumn{4}{c}{\textbf{Net energy}} \\
        \cmidrule(lr){2-5}\cmidrule(lr){6-9}
        \textbf{Scheme} & \textbf{0} & \textbf{5} & \textbf{20} & \textbf{50} & \textbf{0} & \textbf{5} & \textbf{20} & \textbf{50} \\
        \midrule
""" + body + "        \\bottomrule\n    \\end{tabular}\n\\end{table}\n")

# Figure: lifetime x E_wake (net energy solid; total dashed).
xs = np.linspace(0, 50, 101)
fig, ax = plt.subplots(figsize=(5.4, 3.4))
style = [("Ed25519", INK2), ("Falcon-512", BLUE), ("ML-DSA-44", ORANGE), ("SPHINCS+-128f", AQUA)]
ylab = []
for s, color in style:
    d = ec if s in CLASSICAL else ep
    r = d[(d.esquema == s) & (d.op == "Sign")].iloc[0]
    net = [lifetime(r.E_liq_ref_mJ, r.t_ref_ms, w)["meses"] for w in xs]
    tot = [lifetime(r.E_tot_ref_mJ, r.t_ref_ms, w)["meses"] for w in xs]
    ax.plot(xs, net, color=color)
    ax.plot(xs, tot, color=color, linestyle="--", linewidth=1.4)
    ylab.append((net[-1], s, color))
# right-hand labels, spaced on a log scale so they do not collide
ylab.sort()
placed = []
for y, s_, color in ylab:
    yy = y
    while any(abs(np.log10(yy) - np.log10(p)) < 0.11 for p in placed):
        yy *= 1.12
    placed.append(yy)
    ax.text(xs[-1] + 1, yy, s_, va="center", color=INK, fontsize=8, clip_on=False)
ax.axhline(60, color=INK2, linestyle=":", linewidth=1)
ax.text(49, 60 / 1.08, "60 months: beyond the model's validity", color=INK2, fontsize=7, va="top", ha="right")
ax.set_yscale("log")
ax.set_xlim(0, 50)
ax.set_xlabel("Assumed wake-up energy per event (mJ)")
ax.set_ylabel("Battery lifetime (months, log)")
ax.set_title("Wake-up cost compresses the gap between schemes", loc="left", color=INK, fontsize=9)
ax.plot([], [], color=INK2, label="net energy")
ax.plot([], [], color=INK2, linestyle="--", linewidth=1.4, label="total energy")
ax.legend(frameon=False, loc="upper right", labelcolor=INK, fontsize=8)
fig.subplots_adjust(right=0.78, left=0.12, bottom=0.15, top=0.9)
fig.savefig(OUT / "fig_vida_util_ewake.png", dpi=200)

# ------------------------------------------------------------ B6: Nielsen 2025
NIELSEN_HZ = 240e6
NIEL = [("ML-DSA-44", "Sign", 62e-3), ("Falcon-512", "KeyGen", 1.4), ("SPHINCS+-128f", "Sign", 14.1)]
nrows = []
for s, op, t_n in NIEL:
    cyc_n = t_n * NIELSEN_HZ
    g_ref = select(pqc, s, op)
    g_all = pqc[(pqc.Scheme == s) & (pqc.Operation == op)]
    variants = [("256 B (reference)", g_ref.Time_us), ("pooled (time table)", g_all.Time_us)]
    if s == "ML-DSA-44":
        variants.append(("size sweep only (9 sizes)", g_all[g_all.Type == "Full"].Time_us))
        variants.append(("32 B (sweep)", g_all[(g_all.Type == "Full") & (g_all.StringSize == 32)].Time_us))
        variants.append(("median at 256 B", None))
    for lab, ser in variants:
        if lab == "median at 256 B":
            x = g_ref.Time_us.to_numpy(float) / 1e6
            t_us_mean = np.median(x)
            lo = hi = np.nan
        else:
            x = ser.to_numpy(float) / 1e6
            t_us_mean = x.mean()
            lo, hi = boot(x, np.mean)
        cyc = t_us_mean * CLOCK_HZ
        nrows.append({"esquema": s, "op": op, "amostra": lab, "Nielsen_ms": t_n * 1e3,
                      "Nielsen_Mciclos": cyc_n / 1e6, "nossa_ms": t_us_mean * 1e3, "nossos_Mciclos": cyc / 1e6,
                      "razao": cyc / cyc_n, "razao_ic_lo": lo * CLOCK_HZ / cyc_n, "razao_ic_hi": hi * CLOCK_HZ / cyc_n,
                      "razao_tempo": t_us_mean / t_n})
nl = pd.DataFrame(nrows)
nl.to_csv(OUT / "b6_nielsen_por_ciclo.csv", index=False)
lines += ["## B6: per-cycle comparison with Nielsen et al. (2025)\n",
          "Cycles = wall-clock time x nominal frequency (160 MHz here, 240 MHz in Nielsen). There is no cycle counter "
          "on either side; the ratio assumes time scales with the clock, which ignores differences in "
          "Flash wait states and cache between Xtensa and RISC-V. Ratio > 1: more cycles here. Nielsen's message size "
          "and number of repetitions are not stated in the paper.\n",
          md(nl, floatfmt=".2f"), ""]

# ------------------------------------------------------- memory at the reference size
# Paper memory table (tab:memory): maximum of HeapUsed and StackUsed (FreeRTOS high-water mark) over
# all iterations at 256 B. KeyGen has no message: all its iterations. ML-DSA-44 Sign includes the
# 1000-sample tail block at 256 B (Type == TailFixed256) and the 100 samples of the main block.
mem_rows = []
for s in L1:
    for op in OPS:
        gt = pqc[(pqc.Scheme == s) & (pqc.Operation == op)]      # all sizes
        g = gt if op == "KeyGen" else gt[gt.StringSize == REF]
        mem_rows.append({"scheme": s, "op": op, "n": len(g),
                         "heap_max": g.HeapUsed.max(), "heap_min": g.HeapUsed.min(),
                         "stack_max": g.StackUsed.max(), "stack_min": g.StackUsed.min(),
                         "stack_mean": g.StackUsed.mean(),
                         "stack_mean_8192": gt[gt.StringSize == 8192].StackUsed.mean() if op != "KeyGen" else np.nan,
                         "stack_max_all_sizes": gt.StackUsed.max(),
                         "heap_max_all_sizes": gt.HeapUsed.max()})
mem = pd.DataFrame(mem_rows)
mem.to_csv(OUT / "b3_memoria_ref256.csv", index=False)
lines += ["## Memory at 256 B (tab:memory)\n",
          "Maximum of `HeapUsed` and `StackUsed` over all iterations at 256 B (KeyGen: all; ML-DSA-44 Sign: "
          "includes the 1000-sample tail block). `stack_mean_8192` is the mean of the 8192 B rows, which is what "
          "the thesis report and the earlier version of the table carried.\n",
          md(mem, floatfmt=".1f"), ""]

# ------------------------------------------------------- SLH-DSA (campaign 20260907_162949valido)
# Source of the paper's SLH-DSA numbers (SLH-DSA vs SPHINCS+ table row and paragraph). Campaign
# 20260912_151758 repeats the configuration with nearly identical values; it is here for comparison only.
slh_rows = []
for camp in ["20260907_162949valido", "20260912_151758"]:
    d = pd.read_csv(DATA / f"energia_{camp}_c6.csv")
    for cfg, nm in [("LIBOQS_SLH_DSA_SHA2_128F", "SLH-DSA-128f"), ("LIBOQS_SPHINCS_SHA2_128F", "SPHINCS+-128f")]:
        g = d[d.Config == cfg]
        sg, vf = g[g.Operation == "Sign"], g[g.Operation == "Verify"]
        slh_rows.append({"campaign": camp, "scheme": nm,
                         "keygen_ms": g[g.Operation == "KeyGen"].Time_us.mean() / 1e3,
                         "sign256_ms": sg[sg.StringSize == REF].Time_us.mean() / 1e3,
                         "verify256_ms": vf[vf.StringSize == REF].Time_us.mean() / 1e3,
                         "sign_mean9_ms": sg.groupby("StringSize").Time_us.mean().mean() / 1e3,
                         "verify_mean9_ms": vf.groupby("StringSize").Time_us.mean().mean() / 1e3})
slh = pd.DataFrame(slh_rows)
slh.to_csv(OUT / "b3_slhdsa.csv", index=False)
lines += ["## SLH-DSA (campaign 20260907_162949valido; 20260912_151758 for comparison only)\n",
          md(slh, floatfmt=".2f"), ""]

(OUT / "b3_b6_tabelas.md").write_text("\n".join(lines))
print("\n".join(lines))
