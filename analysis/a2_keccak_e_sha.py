"""A2 and A5 with existing data: cost of Keccak and SHA-2 across all campaigns.

No new data collection. Reads the per-iteration CSV files (`*_c6.csv`) and the C6 log of the
classical campaign and computes:

1. Time slope per message byte (us/B) by scheme and operation, in all campaigns that swept
   32 to 8192 B (SHAKE in ML-DSA, Falcon, MAYO, SNOVA, UOV; SHA-2 in SPHINCS+/SLH-DSA; software
   SHA-256 in wolfSSL LMS/XMSS; hardware SHA-256 in mbedTLS/wolfSSL/micro-ecc; software SHA-512
   in Ed25519).
2. Cost of one Keccak-f[1600] permutation by two independent routes: (a) slope x 136 B
   (SHAKE256 rate); (b) steps of ~2.8 ms in the ML-DSA KeyGen time (each step is one more
   SHAKE block in the rejection sampling, a hypothesis to be confirmed).
3. Time -> cycles conversion: (cycles, time) pairs that the classical code (mbedTLS) logs in the
   campaign of 23/06.
4. Prediction of SPHINCS+-SHAKE-128f from the costs above (compared with the firmware comment,
   which records 315 s per signature without a data file).

Usage: uv run --with pandas --with numpy --with tabulate python analysis/a2_keccak_e_sha.py
Outputs: analysis/out/a2_inclinacoes.csv, a2_degraus_keygen.csv, a2_resumo.md
"""
import re
from pathlib import Path

import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parent
REPO = ROOT.parent
FW = REPO / "resultados_energia"
TCC = FW
OUT = ROOT / "out"
OUT.mkdir(exist_ok=True)

CLOCK_HZ = 160e6
SHAKE256_RATE = 136
SHA256_BLOCK = 64

RUNS = {
    "20260624_085939 (PQC, thesis)": TCC / "energia_20260624_085939_c6.csv",
    "20260623_124610 (classical)": TCC / "energia_20260623_124610_c6.csv",
    "20260907_162949valido (exploratory 1)": FW / "energia_20260907_162949valido_c6.csv",
    "20260912_151758 (exploratory phase 1)": FW / "energia_20260912_151758_c6.csv",
    "20260912_174847 (exploratory phase 2)": FW / "energia_20260912_174847_c6.csv",
    "20260913_110109 (exploratory phase 3, UOV)": FW / "energia_20260913_110109_c6.csv",
}

# hash family each scheme uses for the message (by inspection of the liboqs/wolfSSL code)
FAMILIA = {
    "LIBOQS_ML_DSA_44": "SHAKE256 (portable XKCP)", "LIBOQS_ML_DSA_65": "SHAKE256 (portable XKCP)",
    "LIBOQS_ML_DSA_87": "SHAKE256 (portable XKCP)", "LIBOQS_FALCON_512": "SHAKE256 (portable XKCP)",
    "LIBOQS_FALCON_1024": "SHAKE256 (portable XKCP)", "LIBOQS_MAYO_1": "SHAKE256 (portable XKCP)",
    "LIBOQS_MAYO_2": "SHAKE256 (portable XKCP)", "LIBOQS_SNOVA_24_5_4": "SHAKE256 (portable XKCP)",
    "LIBOQS_SNOVA_25_8_3": "SHAKE256 (portable XKCP)", "LIBOQS_UOV_OV_IP_PKC_SKC": "SHAKE256 (portable XKCP)",
    "LIBOQS_SPHINCS_SHA2_128F": "SHA-256 software (liboqs)", "LIBOQS_SPHINCS_SHA2_128S": "SHA-256 software (liboqs)",
    "LIBOQS_SLH_DSA_SHA2_128F": "SHA-256 software (liboqs)",
    "WOLFSSL_LMS_L1_H10_W4": "SHA-256 software (wolfSSL)", "WOLFSSL_XMSS_SHA2_10_256": "SHA-256 software (wolfSSL)",
    "MBEDTLS_RSA_2048_SHA256": "SHA-256 hardware (mbedTLS)", "MBEDTLS_ECDSA_P256_SHA256": "SHA-256 hardware (mbedTLS)",
    "WOLFSSL_LIB_ECDSA_P256_SHA256": "SHA-256 hardware (wolfSSL/mbedTLS)",
    "MICROECC_LIB_ECDSA_P256_SHA256": "SHA-256 hardware (mbedTLS)",
    "WOLFSSL_LIB_EDDSA_25519": "SHA-512 software (wolfSSL)",
}


# Column labels for the Markdown output only (CSV files keep the original identifiers).
COL = {"familia": "family", "esquemas": "schemes", "campanha": "campaign", "inclinacao_min_us_B": "slope_min_us_B",
       "ms_medio": "mean_ms", "ciclos_por_us_med": "cycles_per_us_median", "ciclos_por_us_min": "cycles_per_us_min",
       "ciclos_por_us_max": "cycles_per_us_max", "ciclos_B_min": "cycles_B_min", "ciclos_B_max": "cycles_B_max"}


def md(df, index=False, **kw):
    df = df.rename(columns=lambda c: COL.get(c, c))
    df.index.names = [COL.get(n, n) for n in df.index.names]
    return df.to_markdown(index=index, **kw)


def slope(sizes, y_ms):
    """OLS of time (ms) against size (B). Returns (us/B, standard error us/B, R2)."""
    x = np.asarray(sizes, float)
    y = np.asarray(y_ms, float)
    A = np.vstack([x, np.ones_like(x)]).T
    coef, res, *_ = np.linalg.lstsq(A, y, rcond=None)
    pred = A @ coef
    ss_res = ((y - pred) ** 2).sum()
    ss_tot = ((y - y.mean()) ** 2).sum()
    se = np.sqrt(ss_res / (len(x) - 2) / ((x - x.mean()) ** 2).sum())
    return coef[0] * 1e3, se * 1e3, 1 - ss_res / ss_tot


rows = []
for run, path in RUNS.items():
    d = pd.read_csv(path)
    d = d[d.Type.isin(["Full", "Subsequent"])]
    for (cfg, op), g in d.groupby(["Config", "Operation"]):
        if op == "KeyGen" or g.StringSize.nunique() < 9 or cfg not in FAMILIA:
            continue
        m_mean = g.groupby("StringSize").Time_us.mean() / 1e3
        m_min = g.groupby("StringSize").Time_us.min() / 1e3
        b_mean, se_mean, r2 = slope(m_mean.index, m_mean.values)
        b_min, se_min, r2m = slope(m_min.index, m_min.values)
        rows.append({
            "campanha": run, "config": cfg, "op": op, "familia": FAMILIA[cfg],
            "n_por_tamanho": int(g.groupby("StringSize").size().median()),
            "t32_ms": m_mean.iloc[0], "t8192_ms": m_mean.iloc[-1],
            "inclinacao_media_us_B": b_mean, "ep_us_B": se_mean, "R2": r2,
            "inclinacao_min_us_B": b_min, "R2_min": r2m,
            "ciclos_por_byte": b_min * CLOCK_HZ / 1e6,
        })
sl = pd.DataFrame(rows)
sl.to_csv(OUT / "a2_inclinacoes.csv", index=False, float_format="%.4f")

# --- Keccak: cost per permutation from the slope (SHAKE256: 136 B per block) ---
shake = sl[sl.familia.str.startswith("SHAKE")]
perm_us = shake.inclinacao_min_us_B * SHAKE256_RATE
# --- SHA-2: cost per 64 B compression in liboqs (SPHINCS+/SLH-DSA Sign, deterministic) ---
sha2 = sl[(sl.familia == "SHA-256 software (liboqs)") & (sl.op == "Sign")]
# SPHINCS+/SLH-DSA Sign passes the message twice through SHA-256 (PRF_msg in HMAC and H_msg),
# so the slope per message byte corresponds to TWO compressions per 64 B block.
SHA2_PASSES = 2
comp_us = sha2.inclinacao_min_us_B * SHA256_BLOCK / SHA2_PASSES
# Short hash calls in one SPHINCS+-SHA2-128f signature (n=16, d=22, h'=3, a=6, k=33, w=16, len=35):
# FORS 33 x (64 PRF + 64 F + 63 H) = 6303; hypertree 22 x (8 leaves x (35 PRF + 35 x 15 F + 1 T_len) + 7 H) = 98890.
N_CALLS_SPX128F = 33 * (64 + 64 + 63) + 22 * (8 * (35 + 35 * 15 + 1) + 7)

# --- ML-DSA KeyGen steps ---
steps = []
for run in ["20260624_085939 (PQC, thesis)"]:
    d = pd.read_csv(RUNS[run])
    for cfg in ["LIBOQS_ML_DSA_44", "LIBOQS_ML_DSA_87"]:
        v = np.sort(d[(d.Config == cfg) & (d.Operation == "KeyGen")].Time_us.values.astype(float))
        # groups values separated by less than 1 ms (noise of ~2 us) and measures the jumps between groups
        cut = np.where(np.diff(v) > 1000)[0] + 1
        groups = np.split(v, cut)
        centers = np.array([g.mean() for g in groups])
        sizes = [len(g) for g in groups]
        for i in range(1, len(centers)):
            steps.append({"config": cfg, "grupo_i": i, "centro_us": centers[i],
                          "salto_us": centers[i] - centers[i - 1], "n_i": sizes[i], "n_ant": sizes[i - 1]})
st = pd.DataFrame(steps)
st.to_csv(OUT / "a2_degraus_keygen.csv", index=False, float_format="%.1f")
# only 1-step jumps (between 2.5 and 3.2 ms); larger jumps would be 2 steps
st1 = st[(st.salto_us > 2500) & (st.salto_us < 3200)]
step_us = st1.salto_us.mean()

# --- cycles x time in the classical log (mbedTLS) ---
pairs = []
cfg = None
pend = None
for line in open(FW / "energia_20260623_124610_c6.log", errors="replace"):
    t, _, s = line.partition("\t")
    s = s.rstrip("\n")
    m = re.search(r"##PROGRESS## fase=\d cfg=\d+ total=\d+ name=(\S+)", s)
    if m:
        cfg = m.group(1)
    m = re.match(r"mbedtls_(gen_keys|sign|verify) time: (\d+) ms", s)
    if m:
        pend = (m.group(1), int(m.group(2)))
        continue
    m = re.match(r"mbedtls_(gen_keys|sign|verify) clock cycle count: (\d+)", s)
    if m and pend and pend[0] == m.group(1):
        pairs.append((cfg, pend[0], pend[1], int(m.group(2))))
        pend = None
pr = pd.DataFrame(pairs, columns=["cfg", "op", "ms", "ciclos"])
# the log time is truncated to whole ms: the bias is up to 1 ms per operation, so it only holds from ~15 ms
pr["ciclos_por_us"] = pr.ciclos / (pr.ms * 1e3)
cyc = (pr[pr.ms >= 15].groupby(["cfg", "op"])
         .agg(n=("ms", "size"), ms_medio=("ms", "mean"), ciclos_por_us_med=("ciclos_por_us", "median"),
              ciclos_por_us_min=("ciclos_por_us", "min"), ciclos_por_us_max=("ciclos_por_us", "max")))
# sum of cycles / sum of times (the truncation bias largely cancels) for software ECDSA
ec = pr[(pr.cfg == "MBEDTLS_ECDSA_P256_SHA256") & (pr.op != "gen_keys")]
ec_ratio = ec.ciclos.sum() / (ec.ms.sum() * 1e3)

# --- SPHINCS+-SHAKE-128f prediction ---
sphincs_sign_ms = pd.read_csv(RUNS["20260624_085939 (PQC, thesis)"])
sphincs_sign_ms = sphincs_sign_ms[(sphincs_sign_ms.Config == "LIBOQS_SPHINCS_SHA2_128F") &
                                  (sphincs_sign_ms.Operation == "Sign") & (sphincs_sign_ms.StringSize == 256)].Time_us.mean() / 1e3
perm_med_ms = perm_us.median() / 1e3
comp_med_ms = comp_us.median() / 1e3
razao = perm_med_ms / comp_med_ms
call_ms = sphincs_sign_ms / N_CALLS_SPX128F           # cost per short call, with overhead
razao_call = perm_med_ms / call_ms
prev_s = N_CALLS_SPX128F * perm_med_ms / 1e3          # each short call becomes one permutation

L = []
L.append("# A2 and A5 with existing data (generated by a2_keccak_e_sha.py)\n")
L.append("## Time slope per message byte (us/B, minimum per size)\n")
agg = (sl[sl.R2_min >= 0.98].groupby(["familia"])
         .agg(esquemas=("config", lambda s: ", ".join(sorted({c.split("_", 1)[1] for c in s}))),
              n_series=("config", "size"),
              min_us_B=("inclinacao_min_us_B", "min"), max_us_B=("inclinacao_min_us_B", "max"),
              ciclos_B_min=("ciclos_por_byte", "min"), ciclos_B_max=("ciclos_por_byte", "max")))
L.append(md(agg, index=True, floatfmt=".3f"))
L.append("\nSeries with R2 < 0.98 (unreliable slope, Verify noise):\n")
bad = sl[sl.R2_min < 0.98][["campanha", "config", "op", "inclinacao_min_us_B", "R2_min"]]
L.append(md(bad, index=False, floatfmt=".3f") if len(bad) else "(none)")
L.append("\n## Keccak-f[1600] permutation\n")
L.append(f"- Via slope x 136 B: median {perm_med_ms:.3f} ms (range {perm_us.min()/1e3:.3f} to {perm_us.max()/1e3:.3f} ms) = "
         f"{perm_med_ms*1e-3*CLOCK_HZ/1e3:.0f} thousand cycles, over {len(perm_us)} series (10 schemes, 5 campaigns).")
L.append(f"- Via ML-DSA-44/87 KeyGen steps: {len(st1)} jumps, mean {step_us/1e3:.3f} ms "
         f"(from {st1.salto_us.min()/1e3:.3f} to {st1.salto_us.max()/1e3:.3f} ms) = {step_us*1e-6*CLOCK_HZ/1e3:.0f} thousand cycles.")
L.append(f"- 64 B SHA-256 compression (liboqs, software), via SPHINCS+/SLH-DSA Sign: median {comp_med_ms*1e3:.1f} us "
         f"= {comp_med_ms*1e-3*CLOCK_HZ:.0f} cycles ({comp_med_ms*1e-3*CLOCK_HZ/64:.0f} cycles/B).")
L.append(f"- Permutation/compression ratio: {razao:.0f}x (Sign passes the message twice through SHA-256).")
L.append(f"- SPHINCS+-SHA2-128f Sign: ~{N_CALLS_SPX128F} short calls, {call_ms*1e3:.1f} us = {call_ms*1e-3*CLOCK_HZ:.0f} cycles per call "
         f"with overhead; permutation/call = {razao_call:.1f}x. Prediction for SPHINCS+-SHAKE-128f (one permutation per call): "
         f"{N_CALLS_SPX128F} x {perm_med_ms:.2f} ms = {prev_s:.0f} s per signature. "
         f"The firmware comment (`bench_pqc.cpp`) records 315 s measured on 07/09/2026, without a data file "
         f"(aborted run), or {315/(sphincs_sign_ms/1e3):.0f}x the SHA-2 variant. Predicted/recorded = {prev_s/315:.2f}.")
L.append("\n## Cycles x time (classical log, mbedTLS)\n")
L.append(md(cyc, index=True, floatfmt=".1f"))
L.append(f"\n- ECDSA P-256 mbedTLS (ECC accelerator with busy-wait polling, CONFIG_MBEDTLS_HARDWARE_ECC=y by default), Sign+Verify: sum of cycles / sum of times = {ec_ratio:.1f} cycles/us (expected 160).")
L.append("- RSA-2048 mbedTLS: Sign (56) and KeyGen (73) are well below 160 cycles/us, Verify (159) is not. The cycle "
         "counter seems not to advance while the CPU sleeps waiting for the RSA accelerator interrupt "
         "(CONFIG_MBEDTLS_MPI_USE_INTERRUPT=y by default). This indicates accelerator use; the counter behavior under WFI "
         "was not verified separately. Polling (as in ECC) would count cycles normally.")
(OUT / "a2_resumo.md").write_text("\n".join(L) + "\n")
print("\n".join(L))
