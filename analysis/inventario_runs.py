"""Inventory of the existing campaigns and stability across campaigns (no new data collection).

Reads the log headers (`Compile time`, `App version`, `ESP-IDF`), the configurations and the N per
(configuration, operation), the INA226 series (duration, mean voltage, mean power per configuration
window) and compares, across campaigns, the times of the deterministic operations.

Usage: uv run --with pandas --with numpy --with tabulate python analysis/inventario_runs.py
Outputs: analysis/out/inventario_runs.csv, inventario_estabilidade.csv, inventario_resumo.md
"""
import re
from pathlib import Path

import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parent
FWD = ROOT.parent
TCC = FWD / "resultados_energia"
OUT = ROOT / "out"
OUT.mkdir(exist_ok=True)

# Column labels for the Markdown output only (CSV files keep the original identifiers).
COL = {"campanha": "campaign", "uso_no_artigo": "use_in_paper", "compilacao": "compile_time", "n_configs": "n_configs",
       "reboots_no_log": "reboots_in_log", "n_linhas_csv": "n_csv_rows", "ina_amostras": "ina_samples",
       "duracao_h": "duration_h", "faixa_pct": "range_pct", "V_media": "V_mean"}


def md(df, index=False, **kw):
    df = df.rename(columns=lambda c: COL.get(c, c))
    df.index.names = [COL.get(n, n) for n in df.index.names]
    return df.to_markdown(index=index, **kw)


# (label, file base, use in the paper)
ENERGIA = [
    ("20260614_173534", "energia_20260614_173534", "no (test campaign, N=10 classical + partial PQC)"),
    ("20260614_180035", "energia_20260614_180035", "no (test)"),
    ("20260614_183203", "energia_20260614_183203", "no (test)"),
    ("20260614_185421", "energia_20260614_185421", "no (superseded by 20260624; used only for stability)"),
    ("20260623_124610", "energia_20260623_124610", "yes: classical baseline (energy and classical tables) and A3"),
    ("20260624_085939", "energia_20260624_085939", "yes: main PQC campaign (time, energy, memory, classical, lifetime tables; per-size results)"),
    ("20260907_162949valido", "energia_20260907_162949valido", "yes: SLH-DSA-SHA2-128f (table row and paragraph SLH-DSA vs SPHINCS+) and stability"),
    ("20260912_151758", "energia_20260912_151758", "no paper number: repeats the SLH-DSA of 0907valido (3083.6 / 190.9 ms at 256 B) and feeds stability; MAYO/SPHINCS+-128s only in the inventory"),
    ("20260912_174847", "energia_20260912_174847", "yes: LMS/XMSS (discussion section); SNOVA only in the inventory"),
    ("20260913_110109", "energia_20260913_110109", "no (UOV, inventory only)"),
]


def header(logpath):
    info = {"compile": "", "app": "", "idf": "", "cpu": "", "seed": "", "boot": 0}
    for line in open(logpath, errors="replace"):
        s = line.partition("\t")[2] or line
        s = s.rstrip("\n")
        if re.search(r"App version:", s):
            info["app"] = s.split(":", 1)[1].strip()
        elif re.search(r"Compile time:", s):
            info["compile"] = s.split(":", 1)[1].strip()
        elif re.search(r"ESP-IDF:", s):
            info["idf"] = s.split(":", 1)[1].strip()
        elif "cpu freq" in s:
            info["cpu"] = s.split(":", 1)[1].strip()
        elif "##RNG_SEED##" in s:
            info["seed"] = s.strip()
        elif "Calling app_main()" in s:
            info["boot"] += 1
    return info


rows, stab = [], []
for rot, base, uso in ENERGIA:
    d = FWD / "resultados_energia"
    csv = pd.read_csv(d / f"{base}_c6.csv")
    csv["Time_us"] = pd.to_numeric(csv.Time_us, errors="coerce")
    csv = csv.dropna(subset=["Time_us"])
    info = header(d / f"{base}_c6.log")
    ina = pd.read_csv(d / f"{base}_ina.csv", usecols=["host_time", "voltage_V", "power_mW"])
    marks = pd.read_csv(d / f"{base}_marks.csv")
    prog = marks[(marks.kind == "progress") & (marks.fase == 2)].sort_values("host_time")
    t_end = marks[marks.kind == "bench_end"].host_time.max()
    idle_t = marks[marks.kind == "idle_start"].host_time.max()
    P_cfg = {}
    for i, (_, r) in enumerate(prog.iterrows()):
        t1 = prog.host_time.iloc[i + 1] if i + 1 < len(prog) else t_end
        m = (ina.host_time >= r.host_time) & (ina.host_time < t1)
        P_cfg[r["name"]] = ina.power_mW[m].mean()
    idle = ina.power_mW[ina.host_time >= idle_t].mean() if pd.notna(idle_t) else np.nan
    n = csv.groupby(["Config", "Operation"]).size()
    rows.append({
        "campanha": rot, "uso_no_artigo": uso, "compilacao": info["compile"], "app_version": info["app"],
        "idf": info["idf"], "cpu": info["cpu"], "seed": "fixed 20260623" if "20260623" in info["seed"] else "n/a",
        "reboots_no_log": info["boot"],
        "n_configs": csv.Config.nunique(), "configs": ", ".join(sorted(csv.Config.unique())),
        "n_linhas_csv": len(csv), "n_min": int(n.min()), "n_max": int(n.max()),
        "ina_amostras": len(ina), "duracao_h": (ina.host_time.iloc[-1] - ina.host_time.iloc[0]) / 3600,
        "V_media": ina.voltage_V.mean(), "V_min": ina.voltage_V.min(), "idle_mW": idle,
    })
    for c, p in P_cfg.items():
        stab.append({"campanha": rot, "config": c, "P_janela_mW": p, "V_media": ina.voltage_V.mean()})
inv = pd.DataFrame(rows)
inv.to_csv(OUT / "inventario_runs.csv", index=False, float_format="%.3f")

# mean power per configuration window in different campaigns (same configuration)
ps = pd.DataFrame(stab)
idle_por_camp = inv.set_index("campanha").idle_mW
ps["idle_mW"] = ps.campanha.map(idle_por_camp)
ps["P_liq_mW"] = ps.P_janela_mW - ps.idle_mW
ps.to_csv(OUT / "inventario_potencia_janela.csv", index=False, float_format="%.2f")
liq = ps.dropna(subset=["P_liq_mW"]).pivot_table(index="config", columns="campanha", values="P_liq_mW")
liq = liq[liq.notna().sum(axis=1) >= 2]
liq["faixa_pct"] = 100 * (liq.max(axis=1) - liq.min(axis=1)) / liq.drop(columns=[]).mean(axis=1)
tot = ps.pivot_table(index="config", columns="campanha", values="P_janela_mW")
tot = tot.loc[liq.index]
tot["faixa_pct"] = 100 * (tot.max(axis=1) - tot.min(axis=1)) / tot.mean(axis=1)

# --- stability of the times across campaigns (deterministic operations, 256 B) ---
RUNS = [("0604_151954", FWD / "resultados_c6/c6_20260604_151954.csv"), ("0604_175854", FWD / "resultados_c6/c6_20260604_175854.csv"),
        ("0604_185956", FWD / "resultados_c6/c6_20260604_185956.csv"), ("0614_162921", FWD / "resultados_c6/c6_20260614_162921.csv"),
        ("0614_185421", FWD / "resultados_energia/energia_20260614_185421_c6.csv"),
        ("0623_165323", TCC / "energia_20260623_165323_c6.csv"),
        ("0624_085939", TCC / "energia_20260624_085939_c6.csv"),
        ("0907_162949valido", FWD / "resultados_energia/energia_20260907_162949valido_c6.csv"),
        ("0912_151758", FWD / "resultados_energia/energia_20260912_151758_c6.csv")]
CASOS = [("LIBOQS_ML_DSA_44", "Verify", 256), ("LIBOQS_FALCON_512", "Sign", 256), ("LIBOQS_FALCON_512", "Verify", 256),
         ("LIBOQS_SPHINCS_SHA2_128F", "KeyGen", 0), ("LIBOQS_SPHINCS_SHA2_128F", "Sign", 256),
         ("LIBOQS_SPHINCS_SHA2_128F", "Verify", 256)]
E = []
for rot, f in RUNS:
    d = pd.read_csv(f)
    d["Time_us"] = pd.to_numeric(d.Time_us, errors="coerce")
    d["StringSize"] = pd.to_numeric(d.StringSize, errors="coerce")
    d = d.dropna(subset=["Time_us"])
    d = d[d.Type != "TailFixed256"]
    for c, op, sz in CASOS:
        g = d[(d.Config == c) & (d.Operation == op) & ((d.StringSize == sz) | (op == "KeyGen"))]
        if len(g):
            E.append({"campanha": rot, "config": c, "op": op, "n": len(g), "media_ms": g.Time_us.mean() / 1e3})
est = pd.DataFrame(E)
piv = est.pivot_table(index=["config", "op"], columns="campanha", values="media_ms")
cv = est.groupby(["config", "op"]).media_ms.agg(["count", "mean", "std", "min", "max"])
cv["faixa_pct"] = 100 * (cv["max"] - cv["min"]) / cv["mean"]
cv["cv_pct"] = 100 * cv["std"] / cv["mean"]
est.to_csv(OUT / "inventario_estabilidade.csv", index=False, float_format="%.2f")

L = ["# Inventory and stability (generated by inventario_runs.py)\n", "## Energy campaigns (resultados_energia/)\n",
     md(inv.drop(columns=["configs"]), index=False, floatfmt=".2f"),
     "\n## Mean window power per configuration and campaign (mW)\n",
     md(ps.pivot_table(index="config", columns="campanha", values="P_janela_mW"), index=True, floatfmt=".1f"),
     "\n## Window power net of the campaign's own idle (mW) and relative range (faixa_pct = range %)\n", md(liq, index=True, floatfmt=".1f"),
     "\n## Total window power (mW), same configurations, and relative range (faixa_pct = range %)\n", md(tot, index=True, floatfmt=".1f"),
     "\n## Stability of the times across campaigns (ms, mean per campaign)\n", md(piv, index=True, floatfmt=".1f"),
     "\nVariation across campaigns (faixa_pct = (max - min) / mean, cv_pct = std / mean):\n", md(cv, index=True, floatfmt=".2f")]
(OUT / "inventario_resumo.md").write_text("\n".join(L) + "\n")
print("\n".join(L))
