"""A3 with existing data: power per operation from the raw INA226 series.

No new data collection. The C6 log (`*_c6.log`) stamps, with the host clock, the line the firmware
prints when each operation finishes (PQC: the CSV line itself; classical: `SUCCESS AT sign`
etc.), and the CSV gives the duration `Time_us` of each operation. Each operation therefore occupies
the interval [t_end - Time_us, t_end] on the host clock, the same one used by `*_ina.csv`. The original
pipeline (`analyze_energia.py`) ignores these stamps and uses the mean over the whole configuration window.

Model. Each INA226 sample is the power average over a window of W = 35.2 ms (16 averages x
(1.1 ms shunt voltage + 1.1 ms bus voltage), continuous mode, alternating the two channels),
which ends `tau` before the instant at which the host stamped it:

    P_i = p_out + sum_op (p_op - p_out) * f_op,i(tau)

where f_op,i is the fraction of sample i's window covered by operations of type `op` and p_out is the
power outside the timed operations (serial logging, pauses, initialization, with the CPU on).
`tau` (common to all configurations of the campaign) is fitted by a sweep and the p values by least
squares. 95% CI by block bootstrap over consecutive samples.

Sensitivity: W = 17.6 ms (shunt channel only) instead of 35.2 ms.

Limits: the method was not validated against a known load. The alignment between the two serial
ports is estimated from the data itself (tau). Operations of 20 ms occupy less than one window.

Outputs: out/a3_potencia_classica.csv, out/a3_potencia_pqc.csv, out/a3_resumo.md,
        out/fig_perfil_potencia.png (power profile of one SPHINCS+-128f signature)

Usage: uv run --with pandas --with numpy --with matplotlib --with tabulate python analysis/a3_potencia_por_operacao.py
"""
import re
from pathlib import Path

import matplotlib.pyplot as plt
import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parent
FW = ROOT.parent / "resultados_energia"
OUT = ROOT / "out"
FIG = OUT
OUT.mkdir(exist_ok=True)
FIG.mkdir(exist_ok=True)

CLA = FW / "energia_20260623_124610"
PQC = FW / "energia_20260624_085939"
W_MAIN, W_SHUNT = 0.0352, 0.0176
TAUS = np.arange(-0.04, 0.10, 0.002)
RNG = np.random.default_rng(7)

NOMES = {
    "LIBOQS_ML_DSA_44": "ML-DSA-44", "LIBOQS_FALCON_512": "Falcon-512",
    "LIBOQS_SPHINCS_SHA2_128F": "SPHINCS+-128f", "LIBOQS_ML_DSA_65": "ML-DSA-65",
    "LIBOQS_ML_DSA_87": "ML-DSA-87", "LIBOQS_FALCON_1024": "Falcon-1024",
    "WOLFSSL_LIB_ECDSA_P256_SHA256": "ECDSA P-256 (wolfSSL)", "WOLFSSL_LIB_EDDSA_25519": "Ed25519",
    "MBEDTLS_ECDSA_P256_SHA256": "ECDSA P-256 (mbedTLS)", "MICROECC_LIB_ECDSA_P256_SHA256": "ECDSA P-256 (micro-ecc)",
    "MBEDTLS_RSA_2048_SHA256": "RSA-2048",
}
OPS = ["KeyGen", "Sign", "Verify"]


def md(df, **kw):
    """Markdown table with English column labels (CSV files keep the original identifiers)."""
    df = df.rename(columns={"esquema": "scheme", "modelo": "model", "ativa_lo": "active_lo", "ativa_hi": "active_hi",
                            "fracao_ativa": "active_fraction", "n_amostras": "n_samples", "t_ms": "t_ms"})
    return df.to_markdown(index=False, **kw)


# ----------------------------------------------------------------------------- loading
def load_ina(base):
    d = pd.read_csv(str(base) + "_ina.csv", usecols=["host_time", "ts_ms", "power_mW", "voltage_V"])
    # logger clock (ts_ms, ms) mapped to the host clock by a rolling median of the offset:
    # host_time alone has delays of up to ~30 ms in long captures
    off = (d.host_time - d.ts_ms / 1000.0).rolling(301, center=True, min_periods=1).median()
    d["T"] = d.ts_ms / 1000.0 + off
    return d


def ops_pqc(base):
    rows = []
    for line in open(str(base) + "_c6.log", errors="replace"):
        h, _, r = line.partition("\t")
        if not r.startswith("LIBOQS_"):
            continue
        f = r.rstrip("\n").split(",")
        if len(f) != 8:
            continue
        try:
            rows.append((float(h), f[0], f[1], int(f[2]), f[3], float(f[5]) / 1e6))
        except ValueError:
            pass
    return pd.DataFrame(rows, columns=["tend", "cfg", "op", "size", "type", "dur"])


def ops_classical(base):
    csv = pd.read_csv(str(base) + "_c6.csv")
    ev, cfg, phase = [], None, None
    for line in open(str(base) + "_c6.log", errors="replace"):
        m = re.match(r"(\d+\.\d+)\t(.*)", line.rstrip("\n"))
        if not m:
            continue
        t, s = float(m.group(1)), m.group(2)
        if "FASE 2" in s:
            phase = 2
        mm = re.search(r"##PROGRESS## fase=2 cfg=\d+ total=\d+ name=(\S+)", s)
        if mm:
            cfg = mm.group(1)
        mm = re.match(r"SUCCESS AT (gen_keys|sign|verify)", s)
        if mm and phase == 2:
            ev.append((t, mm.group(1), cfg))
    ev = pd.DataFrame(ev, columns=["t", "op", "cfg"])
    opmap = {"gen_keys": "KeyGen", "sign": "Sign", "verify": "Verify"}
    rows = []
    for c, g in ev.groupby("cfg", sort=False):
        for op, gg in g.groupby("op", sort=False):
            cs = csv[(csv.Config == c) & (csv.Operation == opmap[op])]
            assert len(cs) == len(gg), (c, op, len(cs), len(gg))  # the log order and the CSV order coincide
            for t, sz, d in zip(gg.t.values, cs.StringSize.values, cs.Time_us.values):
                rows.append((t, c, opmap[op], int(sz), "Full", d / 1e6))
    return pd.DataFrame(rows, columns=["tend", "cfg", "op", "size", "type", "dur"])


# ----------------------------------------------------------------------------- model
def intervals(g):
    out = {}
    for op, gg in g.groupby("op"):
        gg = gg.sort_values("tend")
        e = gg.tend.values
        s = np.maximum(e - gg.dur.values, np.concatenate([[-1e18], e[:-1]]))
        out[op] = (s, e, np.cumsum(e - s))
    return out


def cover(tq, s, e, cum):
    i = np.searchsorted(e, tq, side="right")
    base = np.where(i > 0, cum[np.maximum(i - 1, 0)], 0.0)
    j = np.minimum(i, len(s) - 1)
    part = np.where((i < len(s)) & (tq > s[j]), np.minimum(tq, e[j]) - s[j], 0.0)
    return base + part


def design(T, W, tau, iv, names):
    hi = T - tau
    lo = hi - W
    cols = []
    for n in names:
        if n not in iv:
            cols.append(np.zeros(len(T)))
        else:
            s, e, cum = iv[n]
            cols.append((cover(hi, s, e, cum) - cover(lo, s, e, cum)) / W)
    return np.vstack(cols).T


def window_data(ina, g, margin=0.3):
    t0 = g.tend.min() - g.dur.iloc[0] - margin
    t1 = g.tend.max() + margin
    m = (ina["T"] >= t0) & (ina["T"] <= t1)
    return ina["T"].values[m], ina.power_mW.values[m], t1 - t0


def ols(X, y):
    A = np.hstack([np.ones((len(y), 1)), X])
    coef = np.linalg.lstsq(A, y, rcond=None)[0]
    sse = ((y - A @ coef) ** 2).sum()
    return coef, sse, A


def scan_tau(sets, W, pooled):
    """Common tau: minimizes the sum of the SSE of all configurations."""
    best = (np.inf, None)
    for tau in TAUS:
        tot = 0.0
        for T, P, iv, names in sets:
            X = design(T, W, tau, iv, names)
            if pooled:
                X = X.sum(axis=1, keepdims=True)
            tot += ols(X, P)[1]
        if tot < best[0]:
            best = (tot, tau)
    return best[1]


def block_boot(A, y, block, n_boot=300):
    """Block bootstrap over consecutive samples, via per-block sufficient statistics."""
    nb = len(y) // block
    idx = np.arange(nb * block).reshape(nb, block)
    AtA = np.stack([A[i].T @ A[i] for i in idx])
    Aty = np.stack([A[i].T @ y[i] for i in idx])
    coefs = []
    for _ in range(n_boot):
        pick = RNG.integers(0, nb, nb)
        try:
            coefs.append(np.linalg.solve(AtA[pick].sum(0), Aty[pick].sum(0)))
        except np.linalg.LinAlgError:
            pass
    return np.array(coefs)


def fit_config(T, P, iv, names, W, tau, pooled, block, n_boot=300):
    X = design(T, W, tau, iv, names)
    if pooled:
        X = X.sum(axis=1, keepdims=True)
    coef, sse, A = ols(X, P)
    r2 = 1 - sse / ((P - P.mean()) ** 2).sum()
    bc = block_boot(A, P, block, n_boot)
    p_fora = coef[0]
    act = coef[1:] + coef[0]
    lo_hi = [np.percentile(bc[:, k + 1] + bc[:, 0], [2.5, 97.5]) for k in range(len(act))]
    return dict(p_fora=p_fora, p_act=act, ci=lo_hi, r2=r2, duty=X.sum(axis=1).mean())


# ----------------------------------------------------------------------------- execution
def run_classical():
    ina, ops = load_ina(CLA), ops_classical(CLA)
    short = ["MBEDTLS_ECDSA_P256_SHA256", "WOLFSSL_LIB_ECDSA_P256_SHA256", "MICROECC_LIB_ECDSA_P256_SHA256",
             "WOLFSSL_LIB_EDDSA_25519"]
    sets, per = [], {}
    for c, g in ops.groupby("cfg", sort=False):
        T, P, dur = window_data(ina, g)
        per[c] = (T, P, intervals(g), g)
        if c in short:
            sets.append((T, P, per[c][2], OPS))
    res = []
    for W, label in ((W_MAIN, "W=35.2 ms"), (W_SHUNT, "W=17.6 ms")):
        tau = scan_tau(sets, W, pooled=True)
        for c, (T, P, iv, g) in per.items():
            r = fit_config(T, P, iv, OPS, W, tau, pooled=True, block=30)
            res.append(dict(campanha="classical 20260623_124610", esquema=NOMES[c], config=c, modelo=label, tau_ms=tau * 1e3,
                            P_janela_mW=P.mean(), P_fora_mW=r["p_fora"], P_ativa_mW=r["p_act"][0],
                            ativa_lo=r["ci"][0][0], ativa_hi=r["ci"][0][1], R2=r["r2"],
                            fracao_ativa=r["duty"], n_amostras=len(P)))
    return pd.DataFrame(res)


def run_pqc():
    ina, ops = load_ina(PQC), ops_pqc(PQC)
    sets, per = [], {}
    for c, g in ops.groupby("cfg", sort=False):
        T, P, dur = window_data(ina, g)
        per[c] = (T, P, intervals(g), g)
        sets.append((T, P, per[c][2], OPS))
    res = []
    for W, label in ((W_MAIN, "W=35.2 ms"), (W_SHUNT, "W=17.6 ms")):
        tau = scan_tau(sets, W, pooled=False)
        for c, (T, P, iv, g) in per.items():
            r = fit_config(T, P, iv, OPS, W, tau, pooled=False, block=300, n_boot=200)
            for k, op in enumerate(OPS):
                res.append(dict(campanha="PQC 20260624_085939", esquema=NOMES[c], config=c, modelo=label, op=op,
                                tau_ms=tau * 1e3, P_janela_mW=P.mean(), P_fora_mW=r["p_fora"],
                                P_op_mW=r["p_act"][k], op_lo=r["ci"][k][0], op_hi=r["ci"][k][1], R2=r["r2"],
                                n_amostras=len(P)))
    return pd.DataFrame(res)


def energy_table(cla):
    """Classical energy at 256 B using the active power instead of the window mean."""
    ref = pd.read_csv(OUT / "b3_energia_ref256.csv")
    ref = ref[ref.campanha == "classical"]
    main = cla[cla.modelo == "W=35.2 ms"].set_index("esquema")
    rows = []
    for _, r in ref.iterrows():
        if r.esquema not in main.index or r.esquema == "RSA-2048":
            continue
        m = main.loc[r.esquema]
        rows.append(dict(esquema=r.esquema, op=r.op, t_ms=r.t_ref_ms, P_janela_mW=r.P_janela_mW, P_ativa_mW=m.P_ativa_mW,
                         E_janela_mJ=r.E_tot_ref_mJ, E_ativa_mJ=m.P_ativa_mW * r.t_ref_ms / 1e3,
                         E_ativa_lo_mJ=m.ativa_lo * r.t_ref_ms / 1e3, E_ativa_hi_mJ=m.ativa_hi * r.t_ref_ms / 1e3,
                         E_liq_janela_mJ=r.E_liq_ref_mJ, E_liq_ativa_mJ=(m.P_ativa_mW - r.idle_mW) * r.t_ref_ms / 1e3))
    return pd.DataFrame(rows)


def profile_figure():
    """Power profile of one SPHINCS+-128f signature (256 B), with the corrected alignment."""
    ina, ops = load_ina(PQC), ops_pqc(PQC)
    sub = ops[(ops.cfg == "LIBOQS_SPHINCS_SHA2_128F") & (ops.op == "Sign") & (ops["size"] == 256)]
    sub = sub.sort_values("dur").reset_index(drop=True)
    op = sub.iloc[len(sub) // 2]
    t_end = op.tend
    t_start = t_end - op.dur
    # center of each sample window = T - tau - W/2; tau of the PQC campaign (see a3_resumo.md)
    tau = TAU_PQC
    ctr = ina["T"].values - tau - W_MAIN / 2
    m = (ctr > t_start - 0.8) & (ctr < t_end + 0.8)
    t = ctr[m] - t_start
    p = ina.power_mW.values[m]
    idle = pd.read_csv(FW / "energia_20260624_085939_resultado.csv")["idle_mW"].iloc[0]
    p_win = pd.read_csv(FW / "energia_20260624_085939_resultado.csv").set_index("Config").loc["LIBOQS_SPHINCS_SHA2_128F", "P_med_mW"]
    ink, ink2, grid, surf = "#0b0b0b", "#52514e", "#e4e3df", "#fcfcfb"
    fig, ax = plt.subplots(figsize=(3.33, 1.4), dpi=300)
    fig.patch.set_facecolor(surf)
    ax.set_facecolor(surf)
    ax.axvspan(0, op.dur, color="#e8f0fb", lw=0)
    ax.plot(t, p, color="#2a78d6", lw=0.9, marker="o", ms=1.6, label="INA226 samples")
    ax.axhline(p_win, color="#eb6834", lw=1.2, ls="--", label=f"window mean ({p_win:.1f} mW)")
    ax.axhline(idle, color=ink2, lw=1.2, ls=":")
    ax.text(0.15, idle - 3.5, f"idle ({idle:.1f} mW)", fontsize=7, color=ink2, va="top")
    ax.set_xlabel("Time since start of signing (s)", fontsize=8)
    ax.set_ylabel("Power (mW)", fontsize=8)
    ax.set_yticks([60, 90, 120, 150])
    ax.set_xticks(range(0, 6))
    ax.set_ylim(60, 150)
    ax.tick_params(labelsize=7.5, colors=ink2)
    ax.grid(True, color=grid, lw=0.5)
    for s_ in ("top", "right"):
        ax.spines[s_].set_visible(False)
    ax.legend(fontsize=7, frameon=False, loc="center", bbox_to_anchor=(0.62, 0.5))
    fig.tight_layout(pad=0.4)
    fig.savefig(OUT / "fig_perfil_potencia.png", dpi=300, facecolor=surf)
    plt.close(fig)
    inside = (t > 0.35) & (t < op.dur - 0.05)
    return dict(dur=op.dur, n_in=int(inside.sum()), mean_in=p[inside].mean(), sd_in=p[inside].std(ddof=1),
                lo=p[inside].min(), hi=p[inside].max(), p_win=p_win, idle=idle,
                ramp_pre=p[(t < -0.1)].mean() if (t < -0.1).any() else np.nan)


if __name__ == "__main__":
    cla = run_classical()
    cla.to_csv(OUT / "a3_potencia_classica.csv", index=False, float_format="%.2f")
    pqc = run_pqc()
    pqc.to_csv(OUT / "a3_potencia_pqc.csv", index=False, float_format="%.2f")
    TAU_PQC = pqc[pqc.modelo == "W=35.2 ms"].tau_ms.iloc[0] / 1e3
    en = energy_table(cla)
    en.to_csv(OUT / "a3_energia_classica_ativa.csv", index=False, float_format="%.3f")
    prof = profile_figure()

    L = ["# A3 with existing data: power per operation (generated by a3_potencia_por_operacao.py)\n"]
    L.append("INA226 window: W = 35.2 ms. 95% CI by block bootstrap. `P_fora` is the power outside the timed "
             "operations (serial logging and pauses with the CPU on). `fracao_ativa` is the fraction of samples fitted as active.\n")
    L.append("Column glossary: esquema = scheme, modelo = model, P_janela = window mean power, P_fora = power outside operations, "
             "P_ativa = active power, ativa_lo/ativa_hi = 95% CI bounds, fracao_ativa = active fraction, n_amostras = number of samples, "
             "E_janela/E_ativa = energy with window/active power, E_liq = net of idle, P_op = power during the operation, "
             "op_lo/op_hi = 95% CI bounds.\n")
    L.append("## Classical (campaign 20260623_124610), active power common to the three operations\n")
    L.append(md(cla.drop(columns=["campanha", "config"]), floatfmt=".1f"))
    L.append("\n## Classical energy at 256 B with the active power (mJ, total)\n")
    L.append(md(en, floatfmt=".2f"))
    L.append("\n## PQC (campaign 20260624_085939), power per operation\n")
    L.append(md(pqc[pqc.modelo == "W=35.2 ms"].drop(columns=["campanha", "config", "modelo"]), floatfmt=".1f"))
    L.append("\n## PQC, sensitivity W = 17.6 ms\n")
    L.append(md(pqc[pqc.modelo == "W=17.6 ms"].drop(columns=["campanha", "config", "modelo"]), floatfmt=".1f"))
    L.append(f"\n## SPHINCS+-128f profile (figure)\n\nSignature of {prof['dur']:.2f} s (median duration among the 256 B ones). Inside the "
             f"signal ({prof['n_in']} samples, excluding the initial ramp): mean {prof['mean_in']:.1f} mW, std {prof['sd_in']:.1f}, "
             f"min {prof['lo']:.1f}, max {prof['hi']:.1f}. Configuration window mean: {prof['p_win']:.1f} mW. Idle {prof['idle']:.1f} mW.")
    (OUT / "a3_resumo.md").write_text("\n".join(L) + "\n")
    print("\n".join(L))
