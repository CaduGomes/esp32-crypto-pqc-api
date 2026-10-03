# Supporting analyses for the JISA paper

This directory holds the scripts and generated outputs that back the numbers in the paper
"Measured Time, Energy and Memory Cost of Post-Quantum Digital Signatures on a RISC-V IoT SoC..."
(ESP32-C6, ML-DSA, Falcon, SPHINCS+/SLH-DSA, with classical baselines). Everything here is computed
from the raw measurement files that are versioned in this repository (`resultados_energia/`,
`resultados_c6/`, `resultados_footprint/`). No script needs data from outside the repository.

The scripts only read; they never modify the raw data. All outputs go to `analysis/out/`.

## Layout

```text
analysis/
  b3_b6_reanalise.py        reference-size tables, energy, battery lifetime, per-cycle comparison with Nielsen et al.
  b1_b2_por_tamanho.py      effect of message size, tail block statistics, rejection-loop attempts, 3 figures
  a2_keccak_e_sha.py        cost per message byte (SHAKE256, SHA-2, hardware SHA), Keccak-f[1600] cost, cycles vs time
  a3_potencia_por_operacao.py   power per operation from the raw INA226 series, profile figure
  inventario_runs.py        inventory of all campaigns and stability of the times across campaigns
  ic_ordem.py               distribution-free 95% CI for percentiles (order statistics)
  out/                      generated tables (Markdown, CSV, LaTeX snippets) and figures
```

## How to run

From the repository root (any working directory works, paths are resolved relative to the script):

```bash
# order matters only for a3 (it reads out/b3_energia_ref256.csv written by b3)
uv run --with pandas --with numpy --with scipy --with matplotlib --with tabulate python analysis/b3_b6_reanalise.py
uv run --with pandas --with numpy --with scipy --with matplotlib --with tabulate python analysis/b1_b2_por_tamanho.py
uv run --with pandas --with numpy --with scipy --with matplotlib --with tabulate python analysis/a3_potencia_por_operacao.py
uv run --with pandas --with numpy --with scipy --with matplotlib --with tabulate python analysis/a2_keccak_e_sha.py
uv run --with pandas --with numpy --with scipy --with matplotlib --with tabulate python analysis/inventario_runs.py
uv run --with pandas --with numpy --with scipy --with matplotlib --with tabulate python analysis/ic_ordem.py
```

Run times are a few seconds to about one minute each (`b3_b6_reanalise.py` and
`a3_potencia_por_operacao.py` read the 59 MB INA226 series of the PQC campaign). Bootstrap
resampling uses fixed seeds, so the outputs are reproducible bit for bit.

| script | needs | writes (in `out/`) |
|---|---|---|
| `b3_b6_reanalise.py` | PQC campaign `energia_20260624_085939_{c6,ina,marks}.csv` and `energia_20260624_085939_resultado_tese.csv` (cross-check only); classical campaign `energia_20260623_124610_{c6,ina,marks}.csv` | `b3_b6_tabelas.md`, `b3_ref256.csv`, `b3_por_tamanho.csv`, `b3_energia_ref256.csv`, `b3_memoria_ref256.csv`, `b3_slhdsa.csv`, `b4_vida_util.csv`, `b6_nielsen_por_ciclo.csv`, `tab_*.tex`, `fig_vida_util_ewake.png` |
| `b1_b2_por_tamanho.py` | `energia_20260624_085939_c6.csv` | `b1_b2_tabelas.md`, `fig_hash_por_tamanho.png`, `fig_mldsa44_ecdf.png`, `fig_falcon512_sign_por_tamanho.png` |
| `a2_keccak_e_sha.py` | `_c6.csv` of the campaigns 20260624_085939, 20260623_124610, 20260907_162949valido, 20260912_151758, 20260912_174847, 20260913_110109, and `energia_20260623_124610_c6.log` | `a2_inclinacoes.csv`, `a2_degraus_keygen.csv`, `a2_resumo.md` |
| `a3_potencia_por_operacao.py` | `_ina.csv` and `_c6.log` of the PQC and classical campaigns, `energia_20260624_085939_resultado.csv`, `out/b3_energia_ref256.csv` | `a3_potencia_classica.csv`, `a3_potencia_pqc.csv`, `a3_energia_classica_ativa.csv`, `a3_resumo.md`, `fig_perfil_potencia.png` |
| `inventario_runs.py` | all `energia_*` campaigns plus the `resultados_c6/c6_*` test runs listed in the script | `inventario_runs.csv`, `inventario_estabilidade.csv`, `inventario_potencia_janela.csv`, `inventario_resumo.md` |
| `ic_ordem.py` | `energia_20260624_085939_c6.csv` | `ic_ordem.csv` |

Notes on the generated files:

- Markdown outputs are in English. CSV files keep the original (Portuguese) column identifiers so that
  they stay stable; the glossary is at the end of this file.
- `tab_*.tex` are LaTeX (booktabs) versions of the tables, with the same values as the paper; the typeset tables in the
  paper differ only in layout (for example, the time table also gives the KeyGen CI).
- The paper's tables use the 256-byte values computed by these scripts, not the pipeline summaries
  (`*_resultado.csv`, `*_relatorio.md`). For the main PQC campaign there are two pipeline summaries:
  `energia_20260624_085939_resultado.csv` and `_relatorio.md`, written by the current `analyze_energia.py` and
  `gerar_relatorio.py` (mean of the per-size means, without the ML-DSA tail block: 668.6 ms for ML-DSA-44 Sign), and
  `energia_20260624_085939_resultado_tese.csv` and `_relatorio_tese.md`, written by the earlier pipeline version used
  in the thesis (mean time pooled over all CSV rows, including the 1000-signature tail block: 642.6 ms). The two
  `resultado` files differ only in the ML-DSA Sign rows. `b3_b6_reanalise.py` reads the thesis version to cross-check
  the pooled recomputation and reports both aggregations.

## Mapping from the paper to the outputs

| paper item | where to find it |
|---|---|
| Execution-time table (`tab:time`, 256-byte message, CI, CV, p95/p99) | `out/b3_b6_tabelas.md` section "B3: time at the reference size"; `out/b3_ref256.csv`; `out/tab_tempo_ref.tex` |
| Percentile CIs (order statistics) quoted in the text | `out/ic_ordem.csv`; bootstrap CIs in `out/b3_b6_tabelas.md` ("Tail of the randomized operations") |
| ML-DSA tail latency, rejection-loop attempts (88.1 ms per attempt, 248.4 ms fixed) | `out/b1_b2_tabelas.md` ("ML-DSA tail"), `out/fig_mldsa44_ecdf.png` |
| Message-size effect, hash cost (Figure `fig:hash`) | `out/b1_b2_tabelas.md`, `out/fig_hash_por_tamanho.png`, `out/a2_resumo.md`, `out/a2_inclinacoes.csv` |
| Power profile of one SPHINCS+-128f signature (Figure `fig:profile`) | `out/fig_perfil_potencia.png`, `out/a3_resumo.md` |
| Energy-per-operation table (`tab:energy`) | `out/b3_b6_tabelas.md` ("Energy per operation at 256 B", "B5"), `out/b3_energia_ref256.csv`, `out/tab_energia_ref.tex` |
| Power per operation, segmentation check, corrected classical energies | `out/a3_resumo.md`, `out/a3_potencia_*.csv`, `out/a3_energia_classica_ativa.csv` |
| Post-quantum vs classical table (`tab:classical`) | classical rows of `out/b3_ref256.csv` and `out/b3_energia_ref256.csv`; per-size means in `out/b3_por_tamanho.csv` |
| Battery-lifetime table (`tab:lifetime`) and wake-up sensitivity | `out/b3_b6_tabelas.md` ("B4"), `out/b4_vida_util.csv`, `out/tab_vida_util.tex`, `out/tab_vida_util_ewake.tex`, `out/fig_vida_util_ewake.png` |
| Comparison with Nielsen et al. (2025) per cycle | `out/b3_b6_tabelas.md` ("B6"), `out/b6_nielsen_por_ciclo.csv` |
| Higher security levels (ML-DSA-65/87, Falcon-1024) | `out/tab_escala_ref.tex`, `out/b3_ref256.csv` |
| Per-message-size results ("in the data release") | `out/tab_apendice_por_tamanho.tex`, `out/b3_por_tamanho.csv`, tables below |
| Memory table (`tab:memory`): heap, stack | `out/b3_memoria_ref256.csv` and `out/b3_b6_tabelas.md` ("Memory at 256 B"): maximum of the raw columns `HeapUsed`, `StackUsed` of `resultados_energia/energia_20260624_085939_c6.csv` over all iterations at 256 B (see "Memory table" below) |
| Flash footprint | `resultados_footprint/footprint_20260623_130547.{csv,md}` |
| LMS/XMSS (discussion) | raw files of `energia_20260912_174847`; statistics in `*_estatistica.csv` |
| SLH-DSA row of `tab:classical` and the paragraph "SLH-DSA versus SPHINCS+" | raw files of `energia_20260907_162949valido` (`_c6.csv`); recomputed in `out/b3_slhdsa.csv` |
| Stability across campaigns, voltage and idle per campaign | `out/inventario_resumo.md`, `out/inventario_estabilidade.csv`, `out/inventario_runs.csv` |

## Memory table and SLH-DSA source

**Memory table (`tab:memory`).** Heap and stack cells are the **maximum** of `HeapUsed` and `StackUsed` (FreeRTOS
high-water mark) over all iterations at the 256 B reference size of `energia_20260624_085939_c6.csv`. Key generation has
no message, so all its iterations are used (30; Falcon-512: 1000). ML-DSA-44 Sign uses every 256 B sample (the 100 of the
main block and the 1000 of the `TailFixed256` block; the result is identical with or without the tail). Earlier versions
took the stack from the means of the 8192 B rows of the thesis report (17,450, 43,333, 2,744), which contradicted "peak" and
"256 B reference size". `b3_b6_reanalise.py` writes `out/b3_memoria_ref256.csv` and the section "Memory at 256 B" of
`out/b3_b6_tabelas.md`.

| scheme | heap KeyGen / Sign / Verify | stack KeyGen / Sign / Verify |
|---|---|---|
| ML-DSA-44 | 4236 / 544 / 544 | 38,273 / 52,064 / 36,272 |
| Falcon-512 | 2548 / 272 / 272 | 17,456 / 43,392 / 4640 |
| SPHINCS+-128f | 300 / 112 / 112 | 3048 / 2592 / 2880 |

Variation: heap is constant in every iteration and for every message size (one value per scheme and operation). Stack
varies little: ML-DSA-44 KeyGen 38,272 to 38,273 (38,273 in a single iteration; the high-water mark is counted in
bytes, so values need not be multiples of 4); Falcon-512 KeyGen 17,440 to 17,456 and Sign 43,264 to 43,392 (up to
128 B); SPHINCS+-128f Verify 2880 for 32 to 256 B and 2744 for 512 to 8192 B; everything else is constant. The maximum over all
sizes equals the maximum at 256 B in every cell. Heap plus stack of ML-DSA-44 Sign is 544 + 52,064 = 52,608 B = 51.4 KiB.

**SLH-DSA source.** The SLH-DSA numbers in the paper (3083.5 ms signing and 187.5 ms verification at 256 B; 3.09 s,
132 ms and 188 ms averaged over the nine sizes; SPHINCS+ in the same run 5.62 s, 241 ms and 336 ms) come from
`energia_20260907_162949valido`, the part of the 07/09 run before the brownout. `energia_20260912_151758` repeats the
measurement (build b37ba65, no brownout) and gives nearly identical values (3083.6 and 190.9 ms at 256 B; 3.08 s and
186 ms averaged over the sizes). `out/b3_slhdsa.csv` lists both campaigns side by side. The initial heap in the logs of
both September campaigns is 114 KB, against 242,608 B in the main campaign. The 07/09 build also differs otherwise:
`0b5d2fe-dirty` with the liboqs submodule at `aacd398` (main campaign: `25d6801-dirty`, `97f6b86`), and a task stack above
200 KiB (SNOVA peaks at 283,904 B in the same run). The `sdkconfig` is not in the log, so the paper describes it as "a newer
firmware build (larger task stack, newer commit of our liboqs port)".

## Per-message-size results

Message sizes are 32, 64, 128, 256, 512, 1024, 2048, 4096 and 8192 bytes. Mean times in ms from
`out/b3_por_tamanho.csv` (ML-DSA: 100 runs per size from the size sweep; the 1000-signature block at
256 B is excluded here; Falcon, SPHINCS+-128f: 30; classical: 10). Bootstrap 95% CIs per size are in the CSV.

Mean signing time (ms) by message size:

| scheme | 32 | 64 | 128 | 256 | 512 | 1024 | 2048 | 4096 | 8192 |
|:--|--:|--:|--:|--:|--:|--:|--:|--:|--:|
| ML-DSA-44 | 597.0 | 586.4 | 679.8 | 629.0 | 626.1 | 658.3 | 727.2 | 684.2 | 829.3 |
| Falcon-512 | 477.6 | 477.4 | 480.3 | 483.2 | 488.9 | 497.3 | 520.3 | 562.4 | 648.1 |
| SPHINCS+-128f | 5594.9 | 5594.9 | 5595.0 | 5595.1 | 5595.3 | 5595.7 | 5596.6 | 5598.3 | 5601.7 |
| ML-DSA-65 | 1000.3 | 951.7 | 1072.6 | 1076.0 | 1018.8 | 942.2 | 967.3 | 1044.5 | 1063.3 |
| ML-DSA-87 | 1369.0 | 1395.5 | 1357.4 | 1450.2 | 1431.1 | 1384.4 | 1389.5 | 1500.5 | 1626.5 |
| Falcon-1024 | 1022.9 | 1023.0 | 1025.8 | 1028.3 | 1034.3 | 1042.2 | 1065.1 | 1107.6 | 1193.3 |
| RSA-2048 | 364.8 | 341.1 | 342.1 | 340.9 | 341.1 | 341.5 | 341.2 | 340.9 | 341.7 |
| ECDSA P-256 | 22.0 | 22.0 | 22.1 | 22.1 | 22.1 | 22.2 | 22.4 | 22.6 | 23.3 |
| Ed25519 | 17.5 | 17.6 | 17.7 | 17.9 | 18.4 | 19.3 | 21.3 | 25.3 | 33.0 |

Mean verification time (ms) by message size:

| scheme | 32 | 64 | 128 | 256 | 512 | 1024 | 2048 | 4096 | 8192 |
|:--|--:|--:|--:|--:|--:|--:|--:|--:|--:|
| ML-DSA-44 | 289.9 | 289.9 | 292.8 | 295.6 | 301.2 | 312.5 | 332.2 | 374.5 | 459.1 |
| Falcon-512 | 36.4 | 36.4 | 39.2 | 42.1 | 47.8 | 56.2 | 79.1 | 121.0 | 207.0 |
| SPHINCS+-128f | 333.8 | 340.9 | 332.2 | 341.7 | 334.7 | 331.0 | 328.2 | 333.1 | 347.4 |
| ML-DSA-65 | 507.3 | 507.3 | 510.2 | 513.0 | 518.6 | 529.9 | 549.6 | 591.9 | 676.5 |
| ML-DSA-87 | 902.8 | 902.8 | 905.6 | 908.4 | 914.1 | 925.3 | 945.1 | 987.3 | 1071.9 |
| Falcon-1024 | 67.0 | 67.0 | 69.9 | 72.7 | 78.4 | 86.8 | 109.7 | 151.6 | 237.7 |
| RSA-2048 | 41.5 | 41.5 | 41.5 | 41.5 | 41.5 | 41.6 | 41.6 | 41.7 | 42.0 |
| ECDSA P-256 | 52.2 | 52.2 | 52.2 | 52.3 | 52.2 | 52.4 | 52.5 | 52.8 | 53.5 |
| Ed25519 | 32.8 | 33.2 | 33.1 | 33.2 | 33.7 | 33.8 | 34.8 | 37.2 | 41.2 |

The coefficients of variation per size (all tables) are in `out/b3_b6_tabelas.md`. Summary: Falcon, SPHINCS+
and the classical schemes have CV of at most 0.6% within a size (exceptions: Ed25519 Sign at 32 B, 1.5%, and RSA Sign at 32 B, 21%, one outlier);
ML-DSA signing has CV of 31% to 59% at every size, so its per-size means fluctuate (for ML-DSA-44, n = 100 and
CV about 50% give a standard error of about 30 ms per mean).

## B1/B2: message size and distributions

Script `b1_b2_por_tamanho.py`, source `energia_20260624_085939_c6.csv`. All tables are in `out/b1_b2_tabelas.md`.

1. **ML-DSA samples mix two experiments.** N = 1900 is the size sweep (100 per size x 9 = 900) plus the tail block
   (1000 signatures at a fixed 256 B). Clean numbers for the 256 B block: mean 619.2 ms [599.6, 639.8], p95 1219 ms
   [1134, 1307], p99 1755 ms [1486, 2009], CV 52.5%. The pooled mean over all rows is 642.6 ms and the pooled p99 is 1826 ms.
2. **Hashing the message costs the same in all SHAKE-based schemes.** From 32 B to 8192 B, Falcon-512 signing and
   Falcon-512/1024 and ML-DSA-44/87 verification each grow by about 170 ms (20.9 us/byte). SPHINCS+-SHA2 grows by only
   7 ms (0.8 us/byte). Falcon-512 signing goes from 477.6 ms (32 B) to 648.1 ms (8192 B), +36%. Within a size its CV is at most
   0.2% (`fig_falcon512_sign_por_tamanho.png`); the CV of 10.5% seen when pooling sizes comes from the mix of sizes.
   Falcon-512 verification takes 36.4 ms at 32 B; the pooled 73.9 ms is half message hashing.
3. **Keccak is the main suspect for the slowness of the lattice schemes.** 20.9 us/byte at 160 MHz is about 3300 cycles/byte,
   or about 450 thousand cycles per Keccak-f[1600] permutation (136 B per SHAKE256 block). Portable SHA-256 in the same build
   costs about 133 cycles/byte. See `a2_keccak_e_sha.py` below.
4. **The ML-DSA tail is explained by the rejection loop.** The ECDF has regular steps; each step is one attempt:

   | scheme | ms per attempt | fixed part (ms) | mean attempts | expected (FIPS 204) |
   |---|---|---|---|---|
   | ML-DSA-44 | 88.1 | 248.4 | 4.21 | 4.25 |
   | ML-DSA-65 | 106.2 | 451.1 | 5.04 | 5.10 |
   | ML-DSA-87 | 145.5 | 825.8 | 3.95 | 3.85 |

   The mean number of attempts matches the specification, and the p99 corresponds to about 17 attempts.
5. The size effect on ML-DSA-44 is the same as for the other schemes: the deterministic part (the per-size minimum)
   grows by 169 ms; the per-size means fluctuate (586 to 829 ms) only because of the sampling error of the randomized signing.

## B3 to B6: reference size, energy, battery lifetime, Nielsen

Script `b3_b6_reanalise.py`. All tables are in `out/b3_b6_tabelas.md`.

### B3: time at 256 B

ML-DSA Sign comes from the `TailFixed256` block (n = 1000); the other cells are 30 samples at size 256 (classical: 10).
Percentile bootstrap CIs, 10,000 resamples.

| scheme | KeyGen (ms) | Sign (ms) [95% CI], CV | Verify (ms) |
|---|---|---|---|
| ML-DSA-44 | 300.5 | 619.2 [599.5, 639.9], 52.5%, p95 1219 [1134, 1307], p99 1755 [1486, 2009] | 295.6 |
| Falcon-512 | 8828.5, p95 23,665 [22,262, 26,179], p99 35,261 [31,603, 40,235] | 483.2 (CV 0.2%) | 42.1 |
| SPHINCS+-128f | 239.9 | 5595.1 | 341.7 |
| ML-DSA-65 | 546.2 | 985.5 [956.6, 1015.2] | 513.0 |
| ML-DSA-87 | 940.0 | 1400.5 [1370.0, 1431.9] | 908.4 |
| Falcon-1024 | 16,086.4, p95 41,610 [38,557, 45,431], p99 66,682 [56,677, 74,839] | 1028.3 | 72.7 |

Relative to the pooled (all sizes) means: ML-DSA Sign -3.6%, Falcon Sign -6.2%, ML-DSA Verify -9.7%, Falcon Verify -43%
(73.9 to 42.1 ms), SPHINCS+ no relevant change. The classical schemes change too, because the mean over nine sizes includes
8 KB hashing: Ed25519 Sign 20.9 to 17.9 ms and Verify 34.8 to 33.2 ms; ECDSA Sign 22.3 to 22.1 ms; RSA Sign 343.9 to 340.9 ms.
The classical schemes have only n = 10 per size, so their CIs are indicative. The first call of each size (`Type=First`)
is at most 2% slower than the following ones; the RSA Sign first call at 32 B has CV 21% because of one outlier.

### Energy per operation

How the pipeline computes it: `analyze_energia.py` does not integrate power per operation. For each configuration it
takes the mean power of all INA226 samples between that configuration's `progress fase=2` marker and the next one (the whole
window: KeyGen, Sign and Verify, 22 min to 4.6 h for PQC and 12 to 107 s for the classical schemes) and multiplies it by the
mean operation time measured by the C6 itself: E_op = P_window x t_op, E_net = (P_window - P_idle) x t_op. The same
P_window applies to all three operations of the configuration. The data have no per-operation window: `marks.csv` has only
per-configuration and keygen markers. Consequences:

- Operations shorter than the INA226 period (about 31 to 36 ms) are not resolved independently. The energy of an 18 ms
  signature is the mean power of a window of about 12 s times 18 ms.
- The thesis energy table was pooled across sizes: `resultado_tese.csv` uses the mean time of all CSV rows (the same
  642.6 ms as the pooled ML-DSA-44 mean, with the tail block). The pooled recomputation matches that table to within 1 mJ;
  its values are the `resultado_tese.csv` energies in mWh rounded to 3 significant figures and converted to mJ
  (0.346 mWh x 3600 = 1245.6; 0.0252 x 3600 = 90.7; 0.205 x 3600 = 738.0), so their last digit is not meaningful. The
  paper uses the 256 B values in the next table instead.
- In the classical runs, only 43% to 86% of the window is inside timed operations (Ed25519 43%, ECDSA 49%, RSA 86%), and the
  rest is not idle (only about 2% of the samples are near 81 mW; the rest is serial logging and pauses with the CPU on).
  Using the 90th percentile of the window samples as active power raises the energy by up to 10% (`E_tot_p90_mJ`).

Energy at 256 B (mJ, total / net; P_window x t at 256 B; 1 mWh = 3600 mJ):

| scheme | KeyGen | Sign | Verify |
|---|---|---|---|
| RSA-2048 | 652 / 183 | 38.9 / 10.9 | 4.74 / 1.33 |
| ECDSA P-256 (wolfSSL) | 1.82 / 0.61 | 2.73 / 0.92 | 6.46 / 2.17 |
| Ed25519 | 2.35 / 0.80 | 2.23 / 0.75 | 4.12 / 1.40 |
| ML-DSA-44 | 42.5 / 17.9 | 87.5 / 36.9 | 41.8 / 17.6 |
| Falcon-512 | 1246.6 / 525.2 | 68.2 / 28.7 | 5.94 / 2.50 |
| SPHINCS+-128f | 31.6 / 12.0 | 736.9 / 279.7 | 45.0 / 17.1 |

Exploratory (total): ML-DSA-65 Sign 140.3 mJ, ML-DSA-87 199.8, Falcon-1024 142.1. The time CIs propagated to energy are in
`b3_energia_ref256.csv` (the uncertainty of P_window is not included).

### B5: classical energy

The classical campaign `energia_20260623_124610` (idle 82.07 mW) measured RSA-2048 (mbedTLS), ECDSA P-256 (wolfSSL, mbedTLS
and micro-ecc) and Ed25519 (wolfSSL), with KeyGen, Sign and Verify, so the classical baseline was measured on the same board
and not transcribed from earlier work. The column `samples_per_op` (t / INA226 period) marks what is not resolved:

- Fewer than one sample: ECDSA P-256 KeyGen (0.41) and Sign (0.62); Ed25519 KeyGen (0.53), Sign (0.50) and Verify (0.93);
  ECDSA mbedTLS KeyGen and Sign.
- One to three samples (marginal): RSA Verify (1.17), ECDSA Verify (1.47), Falcon-512 Verify (1.18), Falcon-1024 Verify (2.04).
- The Level 1 PQC operations have 6 to 250 samples per operation, except Falcon Verify.

The thesis quoted Ed25519 at "0.001 mWh (3.6 mJ)" and "1.6 mWh/day". Both come from Sign at 8192 B (32.96 ms, the last size, which is what
`relatorio.md` lists with N = 10): 124.2 mW x 32.96 ms = 4.09 mJ = 0.00114 mWh, and x1440 = 1.64 mWh/day. With the mean over the nine
sizes (20.9 ms) the energy is 2.59 mJ = 0.00072 mWh (1.04 mWh/day). At 256 B it is 2.23 mJ total and 0.75 mJ net (0.89 and
0.30 mWh/day).

### B4: battery model

The model reproduces the thesis lifetime table exactly with the pooled energy of `resultado_tese.csv`: 1440 signatures/day, 5610 mWh usable
(2000 mAh x 3.3 V x 0.85), 33 uW sleep (10 uA at 3.3 V), month = 30.44 days. Falcon 29.9 mWh/day and 187.8 d; ML-DSA-44 37.1
and 151.1 d; SPHINCS+ 295.6 and 19.0 d. That table used total energy (including the 81.7 mW board idle) with a chip-level sleep current. The paper reports
total and net energy at 256 B (below).
Net energy is a lower bound of the chip cost (the board idle includes CPU-on consumption, which belongs to the real cost) and
total energy is an upper bound; the real chip-level cost lies between the two.

Lifetime at 256 B without wake-up cost, in months (total / net bound):

| scheme | E per signature total / net (mJ) | lifetime total | lifetime net |
|---|---|---|---|
| Ed25519 | 2.2 / 0.8 | 110 (> 60) | 169 (> 60) |
| ECDSA P-256 | 2.7 / 0.9 | 98 (> 60) | 159 (> 60) |
| RSA-2048 | 38.9 / 10.9 | 11 | 36 |
| Falcon-512 | 68.2 / 28.7 | 6.6 | 15 |
| ML-DSA-44 | 87.5 / 36.9 | 5.1 | 12 |
| SPHINCS+-128f | 736.9 / 279.7 | 0.6 | 1.6 |

Values above 60 months are reported as a bound because battery self-discharge and shelf life are not modeled. With sleep at 33
uW the model floor is 0.79 mWh/day, which dominates Ed25519 and ECDSA.

Wake-up cost sensitivity (an assumption, not a measurement: the firmware does not use deep sleep). Months, total / net:

| scheme | 0 mJ | 5 mJ | 20 mJ | 50 mJ |
|---|---|---|---|---|
| Ed25519 | > 60 / > 60 | 50 / 60 | 19 / 20 | 8.5 / 8.7 |
| ECDSA P-256 | > 60 / > 60 | 47 / 58 | 19 / 20 | 8.4 / 8.7 |
| RSA-2048 | 11 / 36 | 10 / 26 | 7.6 / 14 | 5.1 / 7.3 |
| Falcon-512 | 6.6 / 15 | 6.1 / 13 | 5.1 / 9.1 | 3.8 / 5.7 |
| ML-DSA-44 | 5.1 / 12 | 4.9 / 10 | 4.2 / 7.8 | 3.3 / 5.2 |
| SPHINCS+-128f | 0.6 / 1.6 | 0.6 / 1.6 | 0.6 / 1.5 | 0.6 / 1.4 |

Daily signature energy only (1440 per day; mWh, total / net): Ed25519 0.89 / 0.30; Falcon-512 27.3 / 11.5; ML-DSA-44 35.0 / 14.8;
SPHINCS+-128f 295 / 112. Without wake-up cost, Ed25519 lasts more than 10 times longer than Falcon; at an assumed 20 mJ per wake-up
it drops to 19 to 20 months against 5 to 9 months for Falcon, so the wake-up cost brings the light schemes closer while
SPHINCS+ stays isolated (`fig_vida_util_ewake.png`).

### B6: per-cycle comparison with Nielsen et al. (2025)

Cycles = wall-clock time x nominal frequency (160 MHz here, 240 MHz in Nielsen), with no cycle counter on either side.
Ratio > 1 means more cycles here.

| operation | Nielsen (ms, Mcycles at 240 MHz) | ours (ms, Mcycles at 160 MHz) | per-cycle ratio | time ratio |
|---|---|---|---|---|
| ML-DSA-44 Sign | 62 (14.9) | 619.2 at 256 B (99.1) | 6.7x [CI 6.4, 6.9] | 10.0x |
| Falcon-512 KeyGen | 1400 (336) | 8828 (1412.6) | 4.2x [4.0, 4.4] | 6.3x |
| SPHINCS+-128f Sign | 14,100 (3384) | 5595 (895) | 0.26x (3.8x fewer cycles) | 0.40x |

The choice of our sample moves the ML-DSA-44 ratio little: pooled (642.6 ms) 6.9x, size sweep only (668.6 ms) 7.2x, 32 B
(597.0 ms) 6.4x, median at 256 B (513.1 ms) 5.5x. Nielsen's message size and number of runs are not stated, and ML-DSA has CV 50%,
so the ML-DSA ratio should be read as 5x to 7x. The per-cycle comparison also ignores Flash wait-state and cache differences
between Xtensa and RISC-V.

### B7: heap measurement

The `HeapUsed` column of the C6 CSV is not a snapshot of `heap_caps_get_info`. The firmware (`bench_pqc.cpp`,
`start/end_measurement`) opens a window with `heap_caps_monitor_local_minimum_free_size_start()`, reads
`esp_get_minimum_free_heap_size()` before and after the call and records the difference, which is the transient heap peak inside
the operation above the starting level. `HeapUsed` is constant across the iterations of each operation (one distinct value per
configuration and operation for PQC; among the classical schemes only RSA Sign has three values), consistent with deterministic
allocation. Limits: the value does not include the persistent heap (contexts and keys), which the log records separately
("Heap persistente: 4360" for ML-DSA-44, from `heap_caps_get_free_size` before and after); the exact API semantics on ESP-IDF
v5.5.1 were not verified independently; and there is no heap calibration test comparable to the stack one (`##CALIB##`). Stack use
is `uxTaskGetStackHighWaterMark`, calibrated by the `##CALIB##` self-test.

### Percentile CIs by order statistics

`ic_ordem.py`, output `out/ic_ordem.csv`. The rank bounds come from the 2.5% and 97.5% quantiles of a Binomial(n, q), so no
distributional assumption is needed. Values quoted in the paper: ML-DSA-44 Sign p99 [1568, 2094] ms, Falcon-512 KeyGen p99
[32,235, 42,757] ms, Falcon-1024 KeyGen p99 [56,677, 81,668] ms.

## Energy method details

The paper keeps the main text short and points here for the details of the energy method.

### Window and pipeline

- The window of each configuration (the timed-run phase, markers `progress fase=2`) lasts 12 s to 107 s for the classical
  schemes and 23 min to 4.6 h for PQC. The mean power P_c is the mean over all INA226 samples in that window.
- Idle: 81.7 mW (PQC campaign) and 82.1 mW (classical campaign), measured after each campaign.
- INA226 in continuous mode, hardware averaging of 16 samples and 1.1 ms conversions, which gives a nominal period of 35.2 ms.
  The mean interval between records was 35.6 ms; for the segmentation, the median of the logger's `ts_ms` is 31 ms (the internal
  oscillator is about 12% fast). The paper says "about 35 ms" and, for the profile figure, "one every 31 ms".

### Segmentation by operation (model and sensitivities)

- The C6 stamps the end of each operation with the host clock, which also stamps the INA226 stream; the duration comes from the
  CSV (`Time_us`). Each operation therefore occupies [t_end - Time_us, t_end] on the host clock. Each INA226 sample averages one
  conversion cycle (nominally 35.2 ms; samples arrive every 31 ms). A least-squares fit regresses the sample power on the fraction
  of the cycle covered by each type of operation, with the delay between the two serial ports (tau) estimated from the data
  (-4 to +4 ms for PQC; 12 to 22 ms for the classical runs). Script: `a3_potencia_por_operacao.py`; outputs `out/a3_*.csv` and
  `out/a3_resumo.md`. Confidence intervals come from a block bootstrap over consecutive samples.
- PQC: 94% to 99% of the window time is inside timed operations. Power per operation: ML-DSA-44 142.6 to 143.1 mW;
  SPHINCS+-128f 131.9 to 132.4 mW (both within 1% of the window mean); Falcon-512 signing 135 mW, KeyGen 142 mW, Verify 147 mW
  against a mean of 141 mW (up to 4%). Window means: 131.7 to 142.7 mW.
- Classical: only 43% (Ed25519), 49% (ECDSA) and 86% (RSA) of the time is in timed operations; the rest is serial logging and
  pauses with the CPU on at about 110 mW. Timed operations: Ed25519 136 to 144 mW against 124 mW for the window (10% to 16%
  above); ECDSA 135 to 139 mW against 123 mW (9% to 12%). The range comes from modeling the sensor window as 17.6 or 35.2 ms
  (W = 31 ms falls inside the range). R-squared of the fit is 0.5 to 0.6 for the classical schemes, with 355 to 406 samples per
  configuration and operations of 18 to 33 ms (shorter than one sample). The RSA fit does not separate the two states. The method
  was not validated against a known load, and the alignment between the two serial ports is estimated from the data itself.
- Corrected energies: Ed25519 Sign 2.4 to 2.6 mJ (instead of 2.23); ECDSA Sign 3.0 to 3.1 mJ (instead of 2.73); ratios of about
  27x and 290x against Falcon-512 and SPHINCS+-128f.

### Other methodology details

- DRBG seed: liboqs draws from an mbedTLS CTR_DRBG initialized once per run with a fixed seed (20260623). The stream is consumed
  continuously (no reseeding per operation), which preserves the variability of rejection and Gaussian sampling and keeps each
  run reproducible. For the exploratory runs split in two parts, the DRBG is seeded once per execution, so the first algorithm of
  each part receives the same stream segment.
- Heap: `heap_caps_monitor_local_minimum_free_size_start/_stop` window, difference of `esp_get_minimum_free_heap_size` before and
  after the call; stack use by `uxTaskGetStackHighWaterMark`.
- Percentile CI by order statistics: ranks given by the 2.5% and 97.5% quantiles of a Binomial(n, q).
- Optimization sweep (not in the data release): ML-DSA-44 minima for KeyGen/Verify/Sign are `-Og` 298.1 / 289.9 / 330.8 ms and
  `-Os` 297.6 / 289.0 / 327.6 ms (under 1% difference, 15% smaller binary, Falcon works); `-O2`/`-O3` 389.4 / 378.5 / 429.1 ms
  (+30%, Falcon crashes with a Load access fault). The `-Og` side agrees with the archived data (Verify min 289.9 ms and Sign min
  330.8 ms in the campaign of 24/06; the archived KeyGen minimum is 295.3 ms, not 298.1). These optimization-level numbers come
  from lab notes, and no raw data file is included.
- Keccak permutation count in ML-DSA-44 verification: ExpandA 16 x 5 = 80; tr = H(pk) 10; mu 1 to 3; c' 7; SampleInBall 1;
  total 99 to 101, times 2.84 ms is about 280 ms of the 290 ms measured.

### Time per byte of the size sweep

Minimum per size, minimum R-squared 0.98, us/B and cycles/B at 160 MHz (`out/a2_inclinacoes.csv`, `out/a2_resumo.md`):

| hash, library | schemes (series) | us/B | cycles/B |
|---|---|---|---|
| SHAKE256, portable XKCP (liboqs) | ML-DSA, Falcon, MAYO, SNOVA, UOV (24) | 20.7 to 21.0 | 3300 to 3370 |
| SHA-256, portable C (liboqs) | SPHINCS+, SLH-DSA, signing (7) | 0.83 to 0.92 | 132 to 147 |
| SHA-512, portable C (wolfSSL) | Ed25519, verification (1) | 1.02 | 164 |
| SHA-256, "hardware path" (mbedTLS, wolfSSL) | RSA, ECDSA verify/sign (3) | 0.06 to 0.16 | 10 to 26 |

SPHINCS+ and SLH-DSA SHA-256 passes the message twice (PRF_msg and H_msg), so a SHA-256 compression costs half the tabulated
per-byte value. The label "hardware path" comes from the build configuration (`CONFIG_MBEDTLS_HARDWARE_SHA=y`), not from direct
observation. Series with R-squared below 0.98 (LMS/XMSS software SHA-256, 0.16 to 0.74) are discarded.

### Keccak and SHA-2 cost, cycles

- Keccak-f[1600] permutation: 2.81 to 2.86 ms (slope x 136 B; median 2.84 ms = 455 thousand cycles) and, independently, steps of
  2.82 to 2.84 ms (12 jumps, mean 2.836 ms) in the ML-DSA-44/87 KeyGen time. Each step is one more SHAKE256 block in the rejection
  sampling of the secret vectors with eta = 2 (ExpandS); ML-DSA-65, with eta = 4, has no steps. 455 thousand cycles is 33x the
  13.8 thousand of an assembly implementation (Stoffelen) and 53x a short SPHINCS+ SHA-256 call with overhead (about 8500
  cycles); the compression alone costs about 4300 cycles (about 105x).
- SPHINCS+-SHAKE-128f prediction: a SPHINCS+-SHA2-128f signature makes about 105,200 short hash calls (FORS 6303, hypertree
  98,890); replacing each by one permutation gives 105,200 x 2.84 ms = 299 s per signature, against the 315 s recorded in a
  firmware comment (ratio 0.95; `out/a2_resumo.md`). The 315 s figure comes from an aborted run and has no archived data file; the paper uses it only as an unarchived note.
- Cycles: the PQC runs have no cycle counter. The classical mbedTLS code logs `clock cycle count` in the campaign of 23/06:
  mbedTLS ECDSA gives 160.4 cycles/us (the ECC peripheral with busy-wait polling counts cycles normally). RSA-2048 gives 56
  (Sign) and 73 (KeyGen) cycles/us, probably because the CPU sleeps waiting for the RSA accelerator interrupt (an inference; Verify
  gives 159).

## Material the paper cites as in the data release

| item | where |
|---|---|
| Per-size Sign and Verify tables | `out/tab_apendice_por_tamanho.tex`, `out/b3_por_tamanho.csv`, `out/b1_b2_tabelas.md`, tables above |
| Wake-up sensitivity table | table above; `out/tab_vida_util_ewake.tex`, `out/b4_vida_util.csv`, `out/fig_vida_util_ewake.png` |
| Time-per-byte table | table above; `out/a2_inclinacoes.csv`, `out/a2_resumo.md` |
| ECDF of ML-DSA-44 signing | `out/fig_mldsa44_ecdf.png` (the text gives 88.1 ms per attempt and 248.4 ms fixed) |
| Flash totals | `resultados_footprint/`; increments in the Flash column of the memory table; totals = baseline 744,744 B + increment (849,064; 900,756; 809,140 B) |
| ML-DSA-65/87 and Falcon-1024 | "Exploratory" rows of the time table; `out/tab_escala_ref.tex` |

## Existing-data inventory

No new data collection was done for the analyses. All campaigns: one ESP32-C6 board (rev v0.1), 160 MHz, ESP-IDF v5.5.1, liboqs
0.15.0 (`97f6b86`), `-Og`, comprehensive heap poisoning, fixed seed 20260623 (the 14/06 runs do not record a seed). All builds are
"-dirty". Details: `out/inventario_resumo.md`.

| campaign | date | content | N | used in the paper |
|---|---|---|---|---|
| `energia_20260614_173534`, `_180035`, `_183203` | 14/06 | pipeline tests: 6 to 8 PQC configs (including Falcon-padded), few iterations | 2 to 18 | no |
| `energia_20260614_185421` | 14/06 | PQC N=10 (6 configs), 9 sizes, INA, idle 90.0 mW | 10 to 90 | stability only |
| `energia_20260623_124610` | 23/06 | **classical baseline**: RSA-2048 (mbedTLS), ECDSA P-256 (mbedTLS, wolfSSL, micro-ecc), Ed25519 (wolfSSL); the log has cycle counts (mbedTLS only) | 10 per size | yes |
| `energia_20260623_165323` | 23/06 | PQC N=10 with First/Subsequent types | 10 to 90 | stability only |
| `resultados_c6/c6_20260623_133357` | 23/06 | ML-DSA-44 Sign (900), Verify, KeyGen | 10 to 891 | stability only |
| `energia_20260624_085939` | 24/06 | **main PQC campaign**: 6 configs, 9 sizes, stratified (Falcon KeyGen 1000, ML-DSA Sign 1900), INA 953 thousand samples, 9.4 h, idle 81.7 mW | 30 to 1900 | yes (time, energy, memory, lifetime, per-size results) |
| `energia_20260907_162949valido` | 07/09 | valid part of an exploratory run (SPHINCS+-128f/128s, SLH-DSA, MAYO, SNOVA, LMS, XMSS); the rest was contaminated by a brownout (degrading supply) | 27 to 1900 | yes (SLH-DSA: table row and paragraph "SLH-DSA versus SPHINCS+"; stability) |
| `energia_20260912_151758` | 12/09 | exploratory phase 1 (build b37ba65, no brownout): SPHINCS+-128f/128s, SLH-DSA-128f, MAYO-1/2; repeats the SLH-DSA measurement of 07/09 with nearly identical values | 27 to 1900 | no paper number (stability and cross-check only) |
| `energia_20260912_174847` | 12/09 | phase 2: SNOVA-24_5_4/25_8_3, LMS, XMSS (native wolfSSL) | 5 to 1900 | yes (LMS/XMSS) |
| `energia_20260913_110109` | 13/09 | phase 3: UOV-ov_Ip_pkc_skc (48 KB stack) | 30 to 1900 | hash slope only |
| `resultados_c6/c6_20260604_*` (10 runs) | 04/06 | first C6 tests (3 with N=10 of 7 PQC configs at 1 or 2 sizes; several CSVs empty, log only) | 2 | stability only |
| `resultados_c6/c6_20260614_162921`, `stats_*` | 14/06 | 8 PQC configs, N=2 | 2 | stability only |
| `logs_ina226/*` | 04/06 | INA226 logs of early tests (about 315 mW, different load) | 5 thousand | no |
| `resultados_footprint/footprint_20260623_130547` | 23/06 | Flash per PQC family | 1 | yes (Flash column) |
| `resultados_energia/descartados/` | 07/09 | README only; the data of the aborted runs is not in the repository | n/a | no |

Findings that depend on the inventory:

- **Repeatability of times** (`out/inventario_estabilidade.csv`): ML-DSA-44 Verify 295.6 to 296.0 ms in 4 campaigns (0.13%);
  Falcon-512 Sign 482.4 to 483.5 ms (0.22%) and Verify 42.02 to 42.10 ms; SPHINCS+-128f KeyGen and Sign in 6 campaigns within
  0.54%; SPHINCS+ Verify varies by 7.3% (CV 2.9%).
- **Power repeats less well than time:** the total window power of the same scheme varies by up to 6% across campaigns (ML-DSA-44
  150.3 to 150.8 mW on 14/06 against 141.4 mW on 24/06; SPHINCS+ 131.7 to 140.5 mW), together with the board idle (81.7 to
  90.7 mW). The window power net of each campaign's idle repeats within 1.2% to 3.5% (ML-DSA, SPHINCS+); Falcon varies by 10%
  because the operation mix changed. This is listed under threats ("Energy method").
- **Supply voltage:** 3.39 to 3.46 V in the valid campaigns. The brownout of 07/09 (supply degrading, a 7% drop over 2 h) affected
  energy, not time (SPHINCS+ Sign within 0.05% at 3.40 V and 3.43 V).
- **Idle values by campaign:** 81.7 (24/06), 82.1 (classical), 86.7 to 87.2 (12/09), 89.9 (13/09), 90.0 to 90.7 mW (14/06).
- **Quantization:** the ML-DSA-44 KeyGen `Time_us` values fall in groups separated by about 2.83 ms (the Keccak step above).
- **No data exists for:** deep-sleep or wake-up energy (the firmware does not use sleep; the INA226 starts 5 s after the C6 boots,
  so even cold-boot energy is not in the data), per-function profiling, PQC cycle counts, builds without heap poisoning, liboqs
  routed to the SHA accelerator, several boards, temperature, SPHINCS+-SHAKE-128f. These appear in the paper as future work or
  threats.
- **Hardware SHA indirect estimate:** the classical schemes (hardware hash path on, `CONFIG_MBEDTLS_HARDWARE_SHA=y`) give RSA-2048
  Verify (mbedTLS) 0.060 us/B and ECDSA wolfSSL Sign and Verify 0.147 and 0.163 us/B (10 to 26 cycles/B), against 0.83 to 0.92 us/B
  for liboqs SHA-256 in C (5.5x to 15x cheaper). This is an upper bound on the possible gain, because the fixed per-call cost of the
  accelerator is not in the data.
- **Operation-level power alignment:** the profile figure of an earlier thesis analysis script took the line's `host_time` as the
  start of the operation, but it is the end. The paper's profile figure was regenerated with the correct alignment by
  `a3_potencia_por_operacao.py`.

## Glossary of CSV column identifiers

The CSV files keep Portuguese identifiers. Translation:

| identifier | meaning |
|---|---|
| `esquema` | scheme |
| `op` | operation (KeyGen, Sign, Verify) |
| `campanha` | campaign |
| `amostra` | sample subset |
| `aleat` | randomized operation (true/false) |
| `modelo` | model (INA226 window assumption, W = 35.2 or 17.6 ms) |
| `P_janela_mW` | mean power of the configuration window (mW) |
| `P_fora_mW` | power outside the timed operations (mW) |
| `P_ativa_mW`, `P_op_mW` | fitted power during operations (common / per operation) |
| `ativa_lo`, `ativa_hi`, `op_lo`, `op_hi` | 95% bootstrap CI bounds |
| `fracao_ativa` | fraction of the window fitted as active |
| `n_amostras` | number of INA226 samples |
| `t_ref_ms`, `t_pool_ms`, `t_mm_ms` | mean time at 256 B, pooled over all rows, mean of per-size means (ms) |
| `E_tot_*`, `E_liq_*` | total energy, energy net of idle (mJ) |
| `amostras_por_op` | INA226 samples per operation (t_op / period) |
| `E_dia`, `dias`, `meses` | energy per day (mWh), lifetime in days and months |
| `energia` (in `b4_vida_util.csv`) | `total` or `net` |
| `razao`, `razao_tempo` | per-cycle ratio and time ratio against Nielsen et al. |
| `familia` | hash family; `inclinacao_*_us_B` is the slope in us/B; `ciclos_por_byte` cycles/B |
| `ms_por_tentativa`, `ms_fixo`, `tentativas_*` | ML-DSA rejection loop: ms per attempt, fixed ms, attempts |
