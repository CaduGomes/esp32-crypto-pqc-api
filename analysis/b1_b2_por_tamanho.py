"""B1/B2: effect of message size and signature-time distributions.

Reads the final campaign (energia_20260624_085939_c6.csv, the same as the paper's time table)
and writes per-size tables, statistics of the tail block and three figures.

Usage: uv run --with pandas --with numpy --with matplotlib python analysis/b1_b2_por_tamanho.py
"""
from pathlib import Path

import matplotlib.pyplot as plt
import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parent
CSV = ROOT.parent / "resultados_energia" / "energia_20260624_085939_c6.csv"
OUT = ROOT / "out"
OUT.mkdir(exist_ok=True)

CLOCK_HZ = 160e6
SHAKE256_RATE = 136  # bytes absorbed per Keccak-f[1600] permutation
RNG = np.random.default_rng(1)

# Reference categorical palette (slots 1-3, fixed order) and text tokens.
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
}


# Column labels for the Markdown output only (the CSV/MD identifiers elsewhere stay unchanged).
COL = {"esquema": "scheme", "amostra": "sample", "operação": "operation", "us_por_byte": "us_per_byte",
       "ciclos_por_byte": "cycles_per_byte", "ms_extra_8KB": "extra_ms_8KB", "ciclos_por_KeccakF": "cycles_per_KeccakF",
       "ms_por_tentativa": "ms_per_attempt", "ms_fixo": "fixed_ms", "tentativas_media": "mean_attempts",
       "esperado_FIPS204": "expected_FIPS204", "frac_1a_tentativa": "frac_first_attempt",
       "tentativas_max": "max_attempts"}


def md(df, **kw):
    df = df.rename(columns=lambda c: COL.get(c, c))
    df.index.names = [COL.get(n, n) for n in df.index.names]
    return df.to_markdown(**kw)


def boot_ci(x, stat, n=10_000):
    idx = RNG.integers(0, len(x), (n, len(x)))
    vals = stat(x[idx], axis=1)
    return np.percentile(vals, [2.5, 97.5])


def summarize(x):
    x = np.asarray(x, float) / 1e3
    return {
        "n": len(x), "mean_ms": x.mean(), "cv_pct": 100 * x.std(ddof=1) / x.mean(),
        "min_ms": x.min(), "p95_ms": np.percentile(x, 95), "p99_ms": np.percentile(x, 99),
    }


d = pd.read_csv(CSV)
d["Scheme"] = d.Config.map(NAMES).fillna(d.Config)
sign = d[d.Operation == "Sign"]
verify = d[d.Operation == "Verify"]
lines = [f"# B1/B2: analysis by message size\n\nSource: `{CSV.name}` (campaign of the time table).\n"]

# 1. How the ML-DSA N = 1900 is composed, and what the time table actually reports.
comp = d.groupby(["Scheme", "Operation", "Type"]).size().rename("n").reset_index()
lines += ["## Sample composition\n", md(comp, index=False), ""]

rows = []
for scheme, g in sign.groupby("Scheme"):
    for label, sub in [("all (current time table)", g), ("size sweep only (Full)", g[g.Type == "Full"]),
                       ("256 B tail block only", g[g.Type == "TailFixed256"])]:
        if len(sub):
            rows.append({"esquema": scheme, "amostra": label, **summarize(sub.Time_us)})
pooled = pd.DataFrame(rows)
lines += ["## Signing: pooled statistics by subset\n",
          md(pooled, index=False, floatfmt=".1f"), ""]

# 2. Tail block with bootstrap CI (mean, p95, p99).
tail_rows = []
for scheme, g in sign[sign.Type == "TailFixed256"].groupby("Scheme"):
    x = g.Time_us.to_numpy(float) / 1e3
    r = summarize(g.Time_us)
    for key, f in [("mean", np.mean), ("p95", lambda a, axis: np.percentile(a, 95, axis=axis)),
                   ("p99", lambda a, axis: np.percentile(a, 99, axis=axis))]:
        lo, hi = boot_ci(x, f)
        r[f"{key}_ci"] = f"[{lo:.1f}, {hi:.1f}]"
    tail_rows.append({"esquema": scheme, **r})
lines += ["## Tail block (fixed 256 B) with 95% bootstrap CI\n",
          md(pd.DataFrame(tail_rows), index=False, floatfmt=".1f"), ""]

# 3. Per-size tables.
per_size = (sign[sign.Type == "Full"].groupby(["Scheme", "StringSize"]).Time_us
            .apply(lambda s: pd.Series(summarize(s))).unstack().reset_index())
lines += ["## Signing by message size (sweep)\n",
          md(per_size, index=False, floatfmt=".1f"), ""]
vmean = verify.groupby(["Scheme", "StringSize"]).Time_us.mean().unstack() / 1e3
lines += ["## Verification: mean by message size (ms)\n", md(vmean, index=True, floatfmt=".1f"), ""]

# 4. Cost of hashing the message: time x size slope in the deterministic operations.
def slope(sub):
    m = sub.groupby("StringSize").Time_us.mean()
    b, _ = np.polyfit(m.index.to_numpy(float), m.to_numpy(), 1)
    return b  # us per byte

slopes = []
for label, sub, hash_fn in [
    ("Falcon-512 Sign", sign[sign.Scheme == "Falcon-512"], "SHAKE256"),
    ("Falcon-512 Verify", verify[verify.Scheme == "Falcon-512"], "SHAKE256"),
    ("Falcon-1024 Verify", verify[verify.Scheme == "Falcon-1024"], "SHAKE256"),
    ("ML-DSA-44 Verify", verify[verify.Scheme == "ML-DSA-44"], "SHAKE256"),
    ("ML-DSA-87 Verify", verify[verify.Scheme == "ML-DSA-87"], "SHAKE256"),
    ("SPHINCS+-128f Sign", sign[sign.Scheme == "SPHINCS+-128f"], "SHA-256"),
]:
    us_b = slope(sub)
    row = {"operação": label, "hash": hash_fn, "us_por_byte": us_b,
           "ciclos_por_byte": us_b * 1e-6 * CLOCK_HZ,
           "ms_extra_8KB": us_b * (8192 - 32) / 1e3}
    if hash_fn == "SHAKE256":
        row["ciclos_por_KeccakF"] = row["ciclos_por_byte"] * SHAKE256_RATE
    slopes.append(row)
slopes = pd.DataFrame(slopes)
lines += ["## Marginal cost of hashing the message (linear regression of the per-size means)\n",
          md(slopes, index=False, floatfmt=".1f"), ""]

# 5. Structure of the ML-DSA tail: time is discrete in attempts of the rejection loop.
# Groups the tail block by gaps > 20 ms; the step between groups is the cost of one attempt.
EXPECTED_ATTEMPTS = {"ML-DSA-44": 4.25, "ML-DSA-65": 5.1, "ML-DSA-87": 3.85}  # FIPS 204, Table 1
att_rows = []
for scheme, g in sign[sign.Type == "TailFixed256"].groupby("Scheme"):
    x = np.sort(g.Time_us.to_numpy(float) / 1e3)
    clusters = np.split(x, np.where(np.diff(x) > 20)[0] + 1)
    step = float(np.median(np.diff([c.mean() for c in clusters])))
    attempts = np.round((x - x.min()) / step) + 1
    att_rows.append({
        "esquema": scheme, "ms_por_tentativa": step, "ms_fixo": x.min() - step,
        "tentativas_media": attempts.mean(), "esperado_FIPS204": EXPECTED_ATTEMPTS.get(scheme),
        "frac_1a_tentativa": (attempts == 1).mean(), "tentativas_max": int(attempts.max()),
    })
lines += ["## ML-DSA tail: attempts of the rejection loop (256 B block)\n",
          md(pd.DataFrame(att_rows), index=False, floatfmt=".2f"), ""]

(OUT / "b1_b2_tabelas.md").write_text("\n".join(lines))

# Figure 1: added time relative to 32 B, by size (single axis, delta in ms).
fig, ax = plt.subplots(figsize=(5.2, 3.2))
series = [
    ("Falcon-512 Sign", sign[sign.Scheme == "Falcon-512"], BLUE, "o"),
    ("ML-DSA-44 Verify", verify[verify.Scheme == "ML-DSA-44"], ORANGE, "s"),
    ("SPHINCS$^{+}$-128f Sign (SHA-256)", sign[sign.Scheme == "SPHINCS+-128f"], AQUA, "^"),
]
for label, sub, color, marker in series:
    m = sub.groupby("StringSize").Time_us.mean() / 1e3
    delta = m - m.iloc[0]
    ax.plot(delta.index, delta.values, color=color, marker=marker, markersize=5, label=label)
    if color != ORANGE:  # the two SHAKE series coincide; one label is enough
        text = f"+{delta.iloc[-1]:.0f} ms" + (" (both SHAKE)" if color == BLUE else "")
        ax.annotate(text, (delta.index[-1], delta.iloc[-1]), xytext=(-10, 0 if color == BLUE else 12), va="center",
                    textcoords="offset points", ha="right", color=INK, fontsize=8)
ax.set_xscale("log", base=2)
ax.set_xticks([32, 128, 512, 2048, 8192], ["32", "128", "512", "2048", "8192"])
ax.set_xlabel("Message size (bytes, log scale)")
ax.set_ylabel("Added time vs. 32 B (ms)")
ax.set_xlim(24, 8192 * 1.4)
ax.legend(frameon=False, loc="upper left", labelcolor=INK)
fig.tight_layout()
fig.savefig(OUT / "fig_hash_por_tamanho.png", dpi=200)

# Figure 2: ECDF of ML-DSA-44 (tail block, 256 B) with p95/p99 marked.
x = np.sort(sign[(sign.Scheme == "ML-DSA-44") & (sign.Type == "TailFixed256")].Time_us / 1e3)
fig, ax = plt.subplots(figsize=(5.2, 3.0))
ax.step(x, np.arange(1, len(x) + 1) / len(x), where="post", color=BLUE)
for p in (95, 99):
    v = np.percentile(x, p)
    ax.axvline(v, color=INK2, linewidth=0.8, linestyle="--")
    ax.annotate(f"p{p} = {v:.0f} ms", (v, 0.08 if p == 95 else 0.25), xytext=(4, 0),
                textcoords="offset points", color=INK, fontsize=8)
ax.set_xlabel("ML-DSA-44 signing time at 256 B (ms)")
ax.set_ylabel("Cumulative fraction")
fig.tight_layout()
fig.savefig(OUT / "fig_mldsa44_ecdf.png", dpi=200)

# Figure 3: Falcon-512 Sign by size (individual points): the pooled spread comes from the size.
f = sign[sign.Scheme == "Falcon-512"]
sizes = sorted(f.StringSize.unique())
fig, ax = plt.subplots(figsize=(5.2, 3.0))
for i, s in enumerate(sizes):
    y = f[f.StringSize == s].Time_us / 1e3
    ax.scatter(np.full(len(y), i) + RNG.uniform(-0.15, 0.15, len(y)), y, s=10, color=BLUE,
               edgecolors=SURFACE, linewidths=0.5)
ax.set_xticks(range(len(sizes)), [str(s) for s in sizes])
ax.set_xlabel("Message size (bytes)")
ax.set_ylabel("Falcon-512 signing time (ms)")
ax.set_title("Falcon-512 signing: per-size CV ≤ 0.2%, spread comes from size", loc="left",
             color=INK, fontsize=9)
fig.tight_layout()
fig.savefig(OUT / "fig_falcon512_sign_por_tamanho.png", dpi=200)

print((OUT / "b1_b2_tabelas.md").read_text())
