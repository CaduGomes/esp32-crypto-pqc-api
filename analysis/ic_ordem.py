"""95% CI for percentiles by order statistics (binomial, distribution-free).

For the q-quantile of n observations, the CI is [x_(l), x_(u)] with l and u given by the binomial(n, q):
l = largest r with P(B < r) <= 0.025 ... (coverage >= 95%).

uv run --with pandas --with numpy --with scipy python analysis/ic_ordem.py
"""
from pathlib import Path
import numpy as np, pandas as pd
from scipy.stats import binom

DATA = Path(__file__).resolve().parents[1] / "resultados_energia"
d = pd.read_csv(DATA / "energia_20260624_085939_c6.csv")
d["ms"] = d["Time_us"] / 1000

def ic(x, q, conf=0.95):
    x = np.sort(np.asarray(x)); n = len(x); a = 1 - conf
    l = int(binom.ppf(a / 2, n, q))          # lower position (1-indexed)
    u = int(binom.ppf(1 - a / 2, n, q)) + 1  # upper
    l = max(l, 1); u = min(u, n)
    return x[l - 1], x[u - 1], np.quantile(x, q)

casos = [("ML-DSA-44", "Sign", "TailFixed256"), ("ML-DSA-65", "Sign", "TailFixed256"),
         ("ML-DSA-87", "Sign", "TailFixed256"), ("Falcon-512", "KeyGen", None),
         ("Falcon-1024", "KeyGen", None)]
rows = []
for esq, op, tp in casos:
    key = esq.replace("ML-DSA-", "LIBOQS_ML_DSA_").replace("Falcon-", "LIBOQS_FALCON_")
    s = d[d.Config.str.upper().str.contains(key.upper().split("LIBOQS_")[1]) & (d.Operation == op)]
    if tp: s = s[s.Type == tp]
    for q in (0.95, 0.99):
        lo, hi, v = ic(s.ms, q)
        rows.append((esq, op, len(s), q, round(v, 1), round(lo, 1), round(hi, 1)))
r = pd.DataFrame(rows, columns=["esquema", "op", "n", "q", "valor_ms", "ic_lo", "ic_hi"])
print(r.to_string(index=False))
r.to_csv(Path(__file__).parent / "out" / "ic_ordem.csv", index=False)
