# B3 to B6: re-analysis (reference size, energy, battery lifetime, Nielsen)

Sources: `energia_20260624_085939_*` (PQC) and `energia_20260623_124610_*` (classical). Reference size: 256 B.

## B3: time at the reference size (256 B), ms

ML-DSA Sign comes from the TailFixed256 block (n = 1000). Classical: n = 10 per operation (a bootstrap CI with n = 10 is only indicative). p95/p99 with CI only for randomized operations.

| scheme                  | op     |    n |    mean | ci95_mean          |   cv |   median |     p95 | p95_ci         |     p99 | p99_ci         |
|:------------------------|:-------|-----:|--------:|:-------------------|-----:|---------:|--------:|:---------------|--------:|:---------------|
| ML-DSA-44               | KeyGen |   30 |   300.5 | [299.2, 301.6]     |  1.1 |    300.9 |   305.3 |                |   306.6 |                |
| ML-DSA-44               | Sign   | 1000 |   619.2 | [599.5, 639.9]     | 52.5 |    513.1 |  1219.4 | [1134, 1307]   |  1754.5 | [1486, 2009]   |
| ML-DSA-44               | Verify |   30 |   295.6 | [295.6, 295.6]     |  0.0 |    295.6 |   295.6 |                |   295.6 |                |
| Falcon-512              | KeyGen | 1000 |  8828.5 | [8365.4, 9284.1]   | 84.3 |   6816.0 | 23664.6 | [22262, 26179] | 35260.9 | [31603, 40235] |
| Falcon-512              | Sign   |   30 |   483.2 | [482.9, 483.5]     |  0.2 |    483.2 |   484.4 |                |   485.0 |                |
| Falcon-512              | Verify |   30 |    42.1 | [42.0, 42.1]       |  0.0 |     42.0 |    42.0 |                |    42.1 |                |
| SPHINCS+-128f           | KeyGen |   30 |   239.9 | [239.8, 239.9]     |  0.1 |    239.8 |   239.8 |                |   240.6 |                |
| SPHINCS+-128f           | Sign   |   30 |  5595.1 | [5595.1, 5595.1]   |  0.0 |   5595.1 |  5595.1 |                |  5595.1 |                |
| SPHINCS+-128f           | Verify |   30 |   341.7 | [341.7, 341.7]     |  0.0 |    341.7 |   341.7 |                |   341.7 |                |
| ML-DSA-65               | KeyGen |   30 |   546.2 | [546.2, 546.2]     |  0.0 |    546.2 |   546.2 |                |   546.2 |                |
| ML-DSA-65               | Sign   | 1000 |   985.5 | [956.6, 1015.2]    | 48.3 |    870.5 |  1939.4 | [1832, 2041]   |  2575.2 | [2360, 2781]   |
| ML-DSA-65               | Verify |   30 |   513.0 | [513.0, 513.0]     |  0.0 |    513.0 |   513.0 |                |   513.0 |                |
| ML-DSA-87               | KeyGen |   30 |   940.0 | [938.0, 941.9]     |  0.6 |    941.9 |   946.3 |                |   949.5 |                |
| ML-DSA-87               | Sign   | 1000 |  1400.5 | [1370.0, 1431.9]   | 35.4 |   1262.1 |  2421.3 | [2278, 2445]   |  3155.2 | [2856, 3880]   |
| ML-DSA-87               | Verify |   30 |   908.4 | [908.4, 908.4]     |  0.0 |    908.4 |   908.4 |                |   908.4 |                |
| Falcon-1024             | KeyGen | 1000 | 16086.4 | [15271.6, 16937.2] | 83.6 |  11845.3 | 41609.6 | [38557, 45431] | 66682.3 | [56677, 74839] |
| Falcon-1024             | Sign   |   30 |  1028.3 | [1027.9, 1028.7]   |  0.1 |   1028.2 |  1029.5 |                |  1030.8 |                |
| Falcon-1024             | Verify |   30 |    72.7 | [72.7, 72.7]       |  0.0 |     72.7 |    72.7 |                |    72.7 |                |
| RSA-2048                | KeyGen |   10 |  5714.0 | [3491.7, 8506.0]   | 75.9 |   4865.5 | 12626.1 |                | 15492.1 |                |
| RSA-2048                | Sign   |   10 |   340.9 | [339.9, 341.9]     |  0.5 |    341.2 |   343.0 |                |   343.3 |                |
| RSA-2048                | Verify |   10 |    41.5 | [41.5, 41.5]       |  0.0 |     41.5 |    41.5 |                |    41.6 |                |
| ECDSA P-256             | KeyGen |   10 |    14.7 | [14.6, 14.9]       |  1.9 |     14.7 |    15.1 |                |    15.4 |                |
| ECDSA P-256             | Sign   |   10 |    22.1 | [22.0, 22.1]       |  0.3 |     22.0 |    22.2 |                |    22.2 |                |
| ECDSA P-256             | Verify |   10 |    52.3 | [52.2, 52.3]       |  0.2 |     52.3 |    52.4 |                |    52.5 |                |
| Ed25519                 | KeyGen |   10 |    18.9 | [18.9, 18.9]       |  0.2 |     18.9 |    19.0 |                |    19.0 |                |
| Ed25519                 | Sign   |   10 |    17.9 | [17.9, 18.0]       |  0.6 |     17.9 |    18.1 |                |    18.2 |                |
| Ed25519                 | Verify |   10 |    33.2 | [33.1, 33.3]       |  0.5 |     33.2 |    33.5 |                |    33.6 |                |
| ECDSA P-256 (mbedTLS)   | KeyGen |   10 |    23.2 | [23.1, 23.3]       |  1.0 |     23.1 |    23.5 |                |    23.7 |                |
| ECDSA P-256 (mbedTLS)   | Sign   |   10 |    27.2 | [27.1, 27.2]       |  0.5 |     27.2 |    27.4 |                |    27.4 |                |
| ECDSA P-256 (mbedTLS)   | Verify |   10 |    40.0 | [40.0, 40.0]       |  0.1 |     40.0 |    40.1 |                |    40.1 |                |
| ECDSA P-256 (micro-ecc) | KeyGen |   10 |   131.4 | [131.4, 131.5]     |  0.1 |    131.4 |   131.6 |                |   131.7 |                |
| ECDSA P-256 (micro-ecc) | Sign   |   10 |   139.0 | [139.0, 139.1]     |  0.1 |    139.1 |   139.1 |                |   139.1 |                |
| ECDSA P-256 (micro-ecc) | Verify |   10 |   151.7 | [151.7, 151.7]     |  0.0 |    151.7 |   151.7 |                |   151.7 |                |

## B3: pooled samples (time table) x reference size

| scheme        | op     |   n_pooled |   mean_pooled |   mean_256B |   diff_pct |
|:--------------|:-------|-----------:|--------------:|------------:|-----------:|
| ML-DSA-44     | KeyGen |         30 |         300.5 |       300.5 |        0.0 |
| ML-DSA-44     | Sign   |       1900 |         642.6 |       619.2 |       -3.6 |
| ML-DSA-44     | Verify |        270 |         327.5 |       295.6 |       -9.7 |
| Falcon-512    | KeyGen |       1000 |        8828.5 |      8828.5 |        0.0 |
| Falcon-512    | Sign   |        270 |         515.1 |       483.2 |       -6.2 |
| Falcon-512    | Verify |        270 |          73.9 |        42.1 |      -43.1 |
| SPHINCS+-128f | KeyGen |         30 |         239.9 |       239.9 |        0.0 |
| SPHINCS+-128f | Sign   |        270 |        5596.4 |      5595.1 |       -0.0 |
| SPHINCS+-128f | Verify |        270 |         335.9 |       341.7 |        1.7 |

## Classical: first call (First) x subsequent calls at 256 B, ms

|                                       |   First |   Subsequent |
|:--------------------------------------|--------:|-------------:|
| ('ECDSA P-256', 'Sign')               |   22.27 |        22.04 |
| ('ECDSA P-256', 'Verify')             |   52.53 |        52.23 |
| ('ECDSA P-256 (mbedTLS)', 'Sign')     |   27.40 |        27.13 |
| ('ECDSA P-256 (mbedTLS)', 'Verify')   |   40.08 |        39.99 |
| ('ECDSA P-256 (micro-ecc)', 'Sign')   |  139.09 |       139.03 |
| ('ECDSA P-256 (micro-ecc)', 'Verify') |  151.73 |       151.73 |
| ('Ed25519', 'Sign')                   |   18.23 |        17.88 |
| ('Ed25519', 'Verify')                 |   33.60 |        33.15 |
| ('RSA-2048', 'Sign')                  |  340.95 |       340.95 |
| ('RSA-2048', 'Verify')                |   41.55 |        41.51 |

## Appendix: mean Sign time by message size (ms)

| scheme        |     32 |     64 |    128 |    256 |    512 |   1024 |   2048 |   4096 |   8192 |
|:--------------|-------:|-------:|-------:|-------:|-------:|-------:|-------:|-------:|-------:|
| ML-DSA-44     |  597.0 |  586.4 |  679.8 |  629.0 |  626.1 |  658.3 |  727.2 |  684.2 |  829.3 |
| Falcon-512    |  477.6 |  477.4 |  480.3 |  483.2 |  488.9 |  497.3 |  520.3 |  562.4 |  648.1 |
| SPHINCS+-128f | 5594.9 | 5594.9 | 5595.0 | 5595.1 | 5595.3 | 5595.7 | 5596.6 | 5598.3 | 5601.7 |
| ML-DSA-65     | 1000.3 |  951.7 | 1072.6 | 1076.0 | 1018.8 |  942.2 |  967.3 | 1044.5 | 1063.3 |
| ML-DSA-87     | 1369.0 | 1395.5 | 1357.4 | 1450.2 | 1431.1 | 1384.4 | 1389.5 | 1500.5 | 1626.5 |
| Falcon-1024   | 1022.9 | 1023.0 | 1025.8 | 1028.3 | 1034.3 | 1042.2 | 1065.1 | 1107.6 | 1193.3 |
| RSA-2048      |  364.8 |  341.1 |  342.1 |  340.9 |  341.1 |  341.5 |  341.2 |  340.9 |  341.7 |
| ECDSA P-256   |   22.0 |   22.0 |   22.1 |   22.1 |   22.1 |   22.2 |   22.4 |   22.6 |   23.3 |
| Ed25519       |   17.5 |   17.6 |   17.7 |   17.9 |   18.4 |   19.3 |   21.3 |   25.3 |   33.0 |

CV (%) of Sign by message size:

| scheme        |   32 |   64 |   128 |   256 |   512 |   1024 |   2048 |   4096 |   8192 |
|:--------------|-----:|-----:|------:|------:|------:|-------:|-------:|-------:|-------:|
| ML-DSA-44     | 50.9 | 48.5 |  58.7 |  46.5 |  51.0 |   51.3 |   45.3 |   46.0 |   44.3 |
| Falcon-512    |  0.2 |  0.2 |   0.2 |   0.2 |   0.2 |    0.2 |    0.2 |    0.2 |    0.1 |
| SPHINCS+-128f |  0.0 |  0.0 |   0.0 |   0.0 |   0.0 |    0.0 |    0.0 |    0.0 |    0.0 |
| ML-DSA-65     | 56.0 | 48.1 |  54.8 |  51.9 |  50.5 |   43.0 |   44.5 |   37.9 |   36.9 |
| ML-DSA-87     | 34.2 | 30.6 |  33.7 |  35.5 |  37.4 |   31.9 |   35.4 |   32.9 |   35.9 |
| Falcon-1024   |  0.1 |  0.1 |   0.1 |   0.1 |   0.1 |    0.1 |    0.1 |    0.1 |    0.1 |
| RSA-2048      | 21.1 |  0.3 |   0.3 |   0.5 |   0.3 |    0.3 |    0.6 |    0.4 |    0.5 |
| ECDSA P-256   |  0.2 |  0.4 |   0.3 |   0.3 |   0.4 |    0.3 |    0.3 |    0.6 |    0.6 |
| Ed25519       |  1.5 |  0.6 |   0.6 |   0.6 |   0.5 |    0.6 |    0.5 |    0.2 |    0.3 |

## Appendix: mean Verify time by message size (ms)

| scheme        |    32 |    64 |   128 |   256 |   512 |   1024 |   2048 |   4096 |   8192 |
|:--------------|------:|------:|------:|------:|------:|-------:|-------:|-------:|-------:|
| ML-DSA-44     | 289.9 | 289.9 | 292.8 | 295.6 | 301.2 |  312.5 |  332.2 |  374.5 |  459.1 |
| Falcon-512    |  36.4 |  36.4 |  39.2 |  42.1 |  47.8 |   56.2 |   79.1 |  121.0 |  207.0 |
| SPHINCS+-128f | 333.8 | 340.9 | 332.2 | 341.7 | 334.7 |  331.0 |  328.2 |  333.1 |  347.4 |
| ML-DSA-65     | 507.3 | 507.3 | 510.2 | 513.0 | 518.6 |  529.9 |  549.6 |  591.9 |  676.5 |
| ML-DSA-87     | 902.8 | 902.8 | 905.6 | 908.4 | 914.1 |  925.3 |  945.1 |  987.3 | 1071.9 |
| Falcon-1024   |  67.0 |  67.0 |  69.9 |  72.7 |  78.4 |   86.8 |  109.7 |  151.6 |  237.7 |
| RSA-2048      |  41.5 |  41.5 |  41.5 |  41.5 |  41.5 |   41.6 |   41.6 |   41.7 |   42.0 |
| ECDSA P-256   |  52.2 |  52.2 |  52.2 |  52.3 |  52.2 |   52.4 |   52.5 |   52.8 |   53.5 |
| Ed25519       |  32.8 |  33.2 |  33.1 |  33.2 |  33.7 |   33.8 |   34.8 |   37.2 |   41.2 |

CV (%) of Verify by message size:

| scheme        |   32 |   64 |   128 |   256 |   512 |   1024 |   2048 |   4096 |   8192 |
|:--------------|-----:|-----:|------:|------:|------:|-------:|-------:|-------:|-------:|
| ML-DSA-44     |  0.0 |  0.0 |   0.0 |   0.0 |   0.0 |    0.0 |    0.0 |    0.0 |    0.0 |
| Falcon-512    |  0.0 |  0.0 |   0.0 |   0.0 |   0.0 |    0.0 |    0.0 |    0.0 |    0.0 |
| SPHINCS+-128f |  0.0 |  0.0 |   0.0 |   0.0 |   0.0 |    0.0 |    0.0 |    0.0 |    0.0 |
| ML-DSA-65     |  0.0 |  0.0 |   0.0 |   0.0 |   0.0 |    0.0 |    0.0 |    0.0 |    0.0 |
| ML-DSA-87     |  0.0 |  0.0 |   0.0 |   0.0 |   0.0 |    0.0 |    0.0 |    0.0 |    0.0 |
| Falcon-1024   |  0.0 |  0.0 |   0.0 |   0.0 |   0.0 |    0.0 |    0.0 |    0.0 |    0.0 |
| RSA-2048      |  0.0 |  0.0 |   0.0 |   0.0 |   0.0 |    0.0 |    0.1 |    0.0 |    0.1 |
| ECDSA P-256   |  0.2 |  0.3 |   0.2 |   0.2 |   0.2 |    0.2 |    0.2 |    0.2 |    0.1 |
| Ed25519       |  0.6 |  0.5 |   0.4 |   0.5 |   0.4 |    0.5 |    0.3 |    0.2 |    0.1 |

## Tail of the randomized operations (95% bootstrap CI of the percentiles)

- ML-DSA-44 Sign: p95 1219 [1134, 1307] ms, p99 1755 [1486, 2009] ms
- Falcon-512 KeyGen: p95 23665 [22262, 26179] ms, p99 35261 [31603, 40235] ms
- ML-DSA-65 Sign: p95 1939 [1832, 2041] ms, p99 2575 [2360, 2781] ms
- ML-DSA-87 Sign: p95 2421 [2278, 2445] ms, p99 3155 [2856, 3880] ms
- Falcon-1024 KeyGen: p95 41610 [38557, 45431] ms, p99 66682 [56677, 74839] ms

## Energy: how the pipeline computes it

`analyze_energia.py` does NOT integrate power per operation. For each configuration it takes the mean power of all INA226 samples between the marker `progress fase=2 idx=k` and the next marker (the whole configuration window: KeyGen, Sign and Verify, from 22 min to 4.6 h for PQC), and multiplies it by a mean operation time measured by the C6 itself: E_op = P_window x t_op, E_net = (P_window - P_idle) x t_op. The same P_window applies to the three operations of the configuration. Per-operation windows (start and end instants of each Sign) do not exist in the data: `marks.csv` only has per-configuration and keygen markers.

Actual period of the INA226 samples: 35.6 ms (PQC) and 35.6 ms (classical), median of `ts_ms`: 31 and 31 ms. Idle measured after the bench: 81.71 mW (PQC) and 82.07 mW (classical).

### Phase 2 windows

`active_fraction` = sum of the times of all iterations / window duration. In the classical runs the window contains time outside the timed operations (serial logging, pauses, key restart), and only ~2% of the samples are near idle, so the time outside the operation is not idle: the mean window power mixes the operation with that time.

| campaign   | config                  |    dur_s |   n_samples |   P_mean |   P_p10 |   P_p50 |   P_p90 |   frac_idle |   active_fraction |
|:-----------|:------------------------|---------:|------------:|---------:|--------:|--------:|--------:|------------:|------------------:|
| PQC        | ML-DSA-44               |  1396.53 |       39284 |   141.39 |  140.96 |  142.90 |  143.43 |        0.00 |              0.94 |
| PQC        | Falcon-512              |  9088.86 |      255665 |   141.20 |  133.62 |  143.10 |  143.43 |        0.00 |              0.99 |
| PQC        | SPHINCS+-128f           |  1635.46 |       46004 |   131.71 |  131.60 |  131.93 |  132.19 |        0.00 |              0.98 |
| PQC        | ML-DSA-65               |  2142.66 |       60271 |   142.32 |  141.86 |  143.46 |  143.98 |        0.00 |              0.96 |
| PQC        | ML-DSA-87               |  3057.31 |       86000 |   142.66 |  141.71 |  143.57 |  143.83 |        0.00 |              0.97 |
| PQC        | Falcon-1024             | 16502.98 |      464215 |   138.24 |  131.43 |  140.67 |  140.93 |        0.00 |              0.99 |
| classical  | ECDSA P-256 (mbedTLS)   |    12.86 |         362 |   119.53 |  114.16 |  121.03 |  126.11 |        0.02 |              0.49 |
| classical  | ECDSA P-256             |    13.98 |         393 |   123.59 |  111.00 |  125.82 |  134.85 |        0.02 |              0.49 |
| classical  | ECDSA P-256 (micro-ecc) |    33.65 |         947 |   131.43 |  121.14 |  135.45 |  135.98 |        0.01 |              0.81 |
| classical  | Ed25519                 |    12.15 |         341 |   124.21 |  113.87 |  125.09 |  136.58 |        0.02 |              0.43 |
| classical  | RSA-2048                |   107.16 |        3015 |   114.11 |  100.93 |  114.13 |  125.07 |        0.01 |              0.86 |

### Cross-check with `resultado_tese.csv` (source of the thesis energy table)

`t_resultado_ms` matches `t_pool_ms` (mean of all rows, including the ML-DSA tail block). The current `analyze_energia.py` would use `t_meanofmeans_ms` (without the tail block); `resultado_tese.csv` was generated by an earlier version. Hence the thesis energy table is POOLED across sizes and, for ML-DSA Sign, dominated by the 1000 samples at 256 B. The paper uses the 256 B values below.

| scheme        | op     |   t_resultado_ms |   t_pool_ms |   t_meanofmeans_ms |   E_resultado_mJ |   E_recalc_pool_mJ |   P_resultado |   P_recalc |
|:--------------|:-------|-----------------:|------------:|-------------------:|-----------------:|-------------------:|--------------:|-----------:|
| Falcon-1024   | KeyGen |        16086.380 |   16086.380 |          16086.380 |         2223.720 |           2223.721 |       138.240 |    138.236 |
| Falcon-1024   | Sign   |         1060.284 |    1060.284 |           1060.284 |          146.570 |            146.570 |       138.240 |    138.236 |
| Falcon-1024   | Verify |          104.540 |     104.540 |            104.540 |           14.450 |             14.451 |       138.240 |    138.236 |
| Falcon-512    | KeyGen |         8828.475 |    8828.475 |           8828.475 |         1246.601 |           1246.600 |       141.200 |    141.202 |
| Falcon-512    | Sign   |          515.058 |     515.058 |            515.058 |           72.727 |             72.727 |       141.200 |    141.202 |
| Falcon-512    | Verify |           73.893 |      73.893 |             73.893 |           10.433 |             10.434 |       141.200 |    141.202 |
| ML-DSA-44     | KeyGen |          300.465 |     300.465 |            300.465 |           42.480 |             42.481 |       141.390 |    141.385 |
| ML-DSA-44     | Sign   |          642.579 |     642.579 |            668.583 |           90.850 |             90.851 |       141.390 |    141.385 |
| ML-DSA-44     | Verify |          327.529 |     327.529 |            327.529 |           46.307 |             46.308 |       141.390 |    141.385 |
| ML-DSA-65     | KeyGen |          546.240 |     546.240 |            546.240 |           77.742 |             77.742 |       142.320 |    142.323 |
| ML-DSA-65     | Sign   |          999.561 |     999.561 |           1015.185 |          142.261 |            142.260 |       142.320 |    142.323 |
| ML-DSA-65     | Verify |          544.931 |     544.930 |            544.930 |           77.555 |             77.556 |       142.320 |    142.323 |
| ML-DSA-87     | KeyGen |          939.972 |     939.972 |            939.972 |          134.096 |            134.095 |       142.660 |    142.659 |
| ML-DSA-87     | Sign   |         1416.271 |    1416.271 |           1433.781 |          202.043 |            202.044 |       142.660 |    142.659 |
| ML-DSA-87     | Verify |          940.366 |     940.366 |            940.366 |          134.150 |            134.152 |       142.660 |    142.659 |
| SPHINCS+-128f | KeyGen |          239.853 |     239.854 |            239.854 |           31.590 |             31.590 |       131.710 |    131.707 |
| SPHINCS+-128f | Sign   |         5596.373 |    5596.373 |           5596.373 |          737.082 |            737.083 |       131.710 |    131.707 |
| SPHINCS+-128f | Verify |          335.888 |     335.888 |            335.888 |           44.240 |             44.239 |       131.710 |    131.707 |

### Thesis energy table x pooled recomputation (mJ)

| scheme        |   thesis_KeyGen |   thesis_Sign |   thesis_Verify |   recalc_KeyGen |   recalc_Sign |   recalc_Verify |
|:--------------|----------------:|--------------:|----------------:|----------------:|--------------:|----------------:|
| ML-DSA-44     |            42.5 |          90.7 |            46.4 |            42.5 |          90.9 |            46.3 |
| Falcon-512    |          1245.6 |          72.7 |            10.4 |          1246.6 |          72.7 |            10.4 |
| SPHINCS+-128f |            31.6 |         738.0 |            44.3 |            31.6 |         737.1 |            44.2 |

## Energy per operation at 256 B (mJ; 1 mWh = 3.6 J)

`samples_per_op` = t_op / INA226 period. Values < 1 mean the operation is shorter than one sample. CI: bootstrap of the time, with P_window fixed (the uncertainty of P is not included).

| scheme        | op     |   P_window_mW |   t_ref_ms |   samples_per_op |   E_tot_ref_mJ |   E_net_ref_mJ |   E_tot_ref_lo |   E_tot_ref_hi |   E_tot_pool_mJ |   E_net_pool_mJ |
|:--------------|:-------|--------------:|-----------:|-----------------:|---------------:|---------------:|---------------:|---------------:|----------------:|----------------:|
| ML-DSA-44     | KeyGen |        141.39 |     300.46 |             8.45 |          42.48 |          17.93 |          42.31 |          42.64 |           42.48 |           17.93 |
| ML-DSA-44     | Sign   |        141.39 |     619.18 |            17.42 |          87.54 |          36.95 |          84.80 |          90.44 |           90.85 |           38.34 |
| ML-DSA-44     | Verify |        141.39 |     295.60 |             8.31 |          41.79 |          17.64 |          41.79 |          41.79 |           46.31 |           19.54 |
| Falcon-512    | KeyGen |        141.20 |    8828.47 |           248.34 |        1246.60 |         525.20 |        1180.84 |        1313.27 |         1246.60 |          525.20 |
| Falcon-512    | Sign   |        141.20 |     483.23 |            13.59 |          68.23 |          28.75 |          68.19 |          68.28 |           72.73 |           30.64 |
| Falcon-512    | Verify |        141.20 |      42.05 |             1.18 |           5.94 |           2.50 |           5.94 |           5.94 |           10.43 |            4.40 |
| SPHINCS+-128f | KeyGen |        131.71 |     239.85 |             6.75 |          31.59 |          11.99 |          31.59 |          31.60 |           31.59 |           11.99 |
| SPHINCS+-128f | Sign   |        131.71 |    5595.07 |           157.39 |         736.91 |         279.72 |         736.91 |         736.91 |          737.08 |          279.79 |
| SPHINCS+-128f | Verify |        131.71 |     341.74 |             9.61 |          45.01 |          17.08 |          45.01 |          45.01 |           44.24 |           16.79 |
| ML-DSA-65     | KeyGen |        142.32 |     546.24 |            15.37 |          77.74 |          33.11 |          77.74 |          77.74 |           77.74 |           33.11 |
| ML-DSA-65     | Sign   |        142.32 |     985.50 |            27.72 |         140.26 |          59.73 |         136.14 |         144.54 |          142.26 |           60.58 |
| ML-DSA-65     | Verify |        142.32 |     512.99 |            14.43 |          73.01 |          31.09 |          73.01 |          73.01 |           77.56 |           33.03 |
| ML-DSA-87     | KeyGen |        142.66 |     939.97 |            26.44 |         134.10 |          57.29 |         133.81 |         134.37 |          134.10 |           57.29 |
| ML-DSA-87     | Sign   |        142.66 |    1400.51 |            39.40 |         199.80 |          85.36 |         195.51 |         204.21 |          202.04 |           86.32 |
| ML-DSA-87     | Verify |        142.66 |     908.42 |            25.55 |         129.59 |          55.36 |         129.59 |         129.59 |          134.15 |           57.31 |
| Falcon-1024   | KeyGen |        138.24 |   16086.38 |           452.50 |        2223.72 |         909.25 |        2109.45 |        2340.43 |         2223.72 |          909.25 |
| Falcon-1024   | Sign   |        138.24 |    1028.30 |            28.93 |         142.15 |          58.12 |         142.09 |         142.21 |          146.57 |           59.93 |
| Falcon-1024   | Verify |        138.24 |      72.70 |             2.04 |          10.05 |           4.11 |          10.05 |          10.05 |           14.45 |            5.91 |

## B5: energy of the classical operations at 256 B (mJ)

`E_tot_p90_mJ` uses the 90th percentile of the window samples as active power (sensitivity: a plausible upper bound, because the mean window P includes time outside the operations).

| scheme                  | op     |   P_window_mW |   t_ref_ms |   samples_per_op |   E_tot_ref_mJ |   E_net_ref_mJ |   E_tot_ref_lo |   E_tot_ref_hi |   E_tot_pool_mJ |   E_net_pool_mJ |   E_tot_p90_mJ |
|:------------------------|:-------|--------------:|-----------:|-----------------:|---------------:|---------------:|---------------:|---------------:|----------------:|----------------:|---------------:|
| RSA-2048                | KeyGen |        114.11 |    5714.04 |           160.73 |         652.05 |         183.08 |         398.20 |         977.67 |          652.05 |          183.08 |         714.65 |
| RSA-2048                | Sign   |        114.11 |     340.95 |             9.59 |          38.91 |          10.92 |          38.79 |          39.01 |           39.25 |           11.02 |          42.64 |
| RSA-2048                | Verify |        114.11 |      41.51 |             1.17 |           4.74 |           1.33 |           4.74 |           4.74 |            4.75 |            1.33 |           5.19 |
| ECDSA P-256             | KeyGen |        123.59 |      14.73 |             0.41 |           1.82 |           0.61 |           1.81 |           1.84 |            1.82 |            0.61 |           1.99 |
| ECDSA P-256             | Sign   |        123.59 |      22.06 |             0.62 |           2.73 |           0.92 |           2.72 |           2.73 |            2.76 |            0.93 |           2.98 |
| ECDSA P-256             | Verify |        123.59 |      52.26 |             1.47 |           6.46 |           2.17 |           6.45 |           6.47 |            6.49 |            2.18 |           7.05 |
| Ed25519                 | KeyGen |        124.21 |      18.92 |             0.53 |           2.35 |           0.80 |           2.35 |           2.35 |            2.35 |            0.80 |           2.58 |
| Ed25519                 | Sign   |        124.21 |      17.92 |             0.50 |           2.23 |           0.75 |           2.22 |           2.23 |            2.59 |            0.88 |           2.45 |
| Ed25519                 | Verify |        124.21 |      33.20 |             0.93 |           4.12 |           1.40 |           4.11 |           4.14 |            4.32 |            1.47 |           4.53 |
| ECDSA P-256 (mbedTLS)   | KeyGen |        119.53 |      23.17 |             0.65 |           2.77 |           0.87 |           2.76 |           2.79 |            2.77 |            0.87 |           2.92 |
| ECDSA P-256 (mbedTLS)   | Sign   |        119.53 |      27.15 |             0.76 |           3.25 |           1.02 |           3.24 |           3.26 |            3.24 |            1.02 |           3.42 |
| ECDSA P-256 (mbedTLS)   | Verify |        119.53 |      40.00 |             1.13 |           4.78 |           1.50 |           4.78 |           4.78 |            4.78 |            1.50 |           5.04 |
| ECDSA P-256 (micro-ecc) | KeyGen |        131.43 |     131.44 |             3.70 |          17.28 |           6.49 |          17.27 |          17.29 |           17.28 |            6.49 |          17.87 |
| ECDSA P-256 (micro-ecc) | Sign   |        131.43 |     139.04 |             3.91 |          18.27 |           6.86 |          18.27 |          18.28 |           18.29 |            6.87 |          18.91 |
| ECDSA P-256 (micro-ecc) | Verify |        131.43 |     151.73 |             4.27 |          19.94 |           7.49 |          19.94 |          19.94 |           19.68 |            7.39 |          20.63 |

### Operations shorter than one INA226 sample (< 1 sample)

| campaign   | scheme                | op     |   t_ref_ms |   samples_per_op |
|:-----------|:----------------------|:-------|-----------:|-----------------:|
| classical  | ECDSA P-256           | KeyGen |      14.73 |             0.41 |
| classical  | ECDSA P-256           | Sign   |      22.06 |             0.62 |
| classical  | Ed25519               | KeyGen |      18.92 |             0.53 |
| classical  | Ed25519               | Sign   |      17.92 |             0.50 |
| classical  | Ed25519               | Verify |      33.20 |             0.93 |
| classical  | ECDSA P-256 (mbedTLS) | KeyGen |      23.17 |             0.65 |
| classical  | ECDSA P-256 (mbedTLS) | Sign   |      27.15 |             0.76 |

### Operations with 1 to 3 samples (marginal resolution)

| campaign   | scheme                | op     |   t_ref_ms |   samples_per_op |
|:-----------|:----------------------|:-------|-----------:|-----------------:|
| PQC        | Falcon-512            | Verify |      42.05 |             1.18 |
| PQC        | Falcon-1024           | Verify |      72.70 |             2.04 |
| classical  | RSA-2048              | Verify |      41.51 |             1.17 |
| classical  | ECDSA P-256           | Verify |      52.26 |             1.47 |
| classical  | ECDSA P-256 (mbedTLS) | Verify |      40.00 |             1.13 |

### Ed25519 Sign: origin of '0.001 mWh (3.6 mJ)' and '1.6 mWh/day'

P_window = 124.2 mW. Sign at 8192 B = 32.96 ms (this is the N = 10 of `relatorio.md`, which lists only the last size): E = 0.00114 mWh = 4.09 mJ; x1440 = 1.64 mWh/day. This is the origin of the '1.6 mWh/day' quoted in the thesis. With the mean over the nine sizes (20.88 ms, the classical-table value): 0.00072 mWh = 2.59 mJ. At 256 B: 2.23 mJ total, 0.75 mJ net (0.89 and 0.30 mWh/day at 1440 signatures).

## B4: reproduction of the thesis lifetime table (pooled)

Usable capacity 5610 mWh; sleep 33 uW (10 uA x 3.3 V); 1440 signatures/day; month = 30.44 days. Active energy = E_sign_tot from `resultado_tese.csv` (pooled).

| scheme        |   E_day |   days |   months |   thesis_E_day |   thesis_days |
|:--------------|--------:|-------:|---------:|---------------:|--------------:|
| ML-DSA-44     |    37.1 |  151.1 |      5.0 |           37.1 |         151.1 |
| Falcon-512    |    29.9 |  187.8 |      6.2 |           29.9 |         187.8 |
| SPHINCS+-128f |   295.6 |   19.0 |      0.6 |          295.6 |          19.0 |

## B4: battery lifetime at 256 B, without wake-up cost (E_wake = 0)

Total energy includes the board's 81.7 mW idle; net is the excess over idle. Sleep uses 33 uW in both cases. The real bounds lie between the two, because the board idle mixes chip consumption (idle CPU at 160 MHz) with board consumption (regulator, USB bridge, LED).

| scheme        |   E_sign_mJ_net |   E_sign_mJ_total |   E_day_net |   E_day_total |   days_net |   days_total |   months_net |   months_total |
|:--------------|----------------:|------------------:|------------:|--------------:|-----------:|-------------:|-------------:|---------------:|
| Ed25519       |             0.8 |               2.2 |         1.1 |           1.7 |     5129.1 |       3335.3 |        168.5 |          109.6 |
| ECDSA P-256   |             0.9 |               2.7 |         1.2 |           1.9 |     4844.2 |       2980.2 |        159.2 |           97.9 |
| RSA-2048      |            10.9 |              38.9 |         5.2 |          16.4 |     1087.8 |        343.1 |         35.7 |           11.3 |
| Falcon-512    |            28.7 |              68.2 |        12.3 |          28.1 |      456.7 |        199.8 |         15.0 |            6.6 |
| ML-DSA-44     |            36.9 |              87.5 |        15.6 |          35.8 |      360.5 |        156.7 |         11.8 |            5.1 |
| SPHINCS+-128f |           279.7 |             736.9 |       112.6 |         295.5 |       49.8 |         19.0 |          1.6 |            0.6 |
| ML-DSA-65     |            59.7 |             140.3 |        24.7 |          56.9 |      227.4 |         98.6 |          7.5 |            3.2 |
| ML-DSA-87     |            85.4 |             199.8 |        34.9 |          80.7 |      160.7 |         69.5 |          5.3 |            2.3 |
| Falcon-1024   |            58.1 |             142.1 |        24.0 |          57.6 |      233.5 |         97.3 |          7.7 |            3.2 |

## B4: sensitivity to the wake-up cost E_wake (months)

E_wake is an ASSUMPTION (not measured). 5, 20 and 50 mJ are plausible values for an ESP32-C6 boot without radio, with Wi-Fi/BLE, or with context restore; they should be replaced by measurements.

|                            |     0 |    5 |   20 |   50 |
|:---------------------------|------:|-----:|-----:|-----:|
| ('Ed25519', 'total')       | 109.6 | 50.1 | 19.0 |  8.5 |
| ('Ed25519', 'net')         | 168.5 | 59.6 | 20.3 |  8.7 |
| ('ECDSA P-256', 'total')   |  97.9 | 47.5 | 18.7 |  8.4 |
| ('ECDSA P-256', 'net')     | 159.2 | 58.4 | 20.1 |  8.7 |
| ('RSA-2048', 'total')      |  11.3 | 10.0 |  7.6 |  5.1 |
| ('RSA-2048', 'net')        |  35.7 | 25.8 | 14.0 |  7.3 |
| ('Falcon-512', 'total')    |   6.6 |  6.1 |  5.1 |  3.8 |
| ('Falcon-512', 'net')      |  15.0 | 12.9 |  9.1 |  5.7 |
| ('ML-DSA-44', 'total')     |   5.1 |  4.9 |  4.2 |  3.3 |
| ('ML-DSA-44', 'net')       |  11.8 | 10.5 |  7.8 |  5.2 |
| ('SPHINCS+-128f', 'total') |   0.6 |  0.6 |  0.6 |  0.6 |
| ('SPHINCS+-128f', 'net')   |   1.6 |  1.6 |  1.5 |  1.4 |
| ('ML-DSA-65', 'total')     |   3.2 |  3.1 |  2.8 |  2.4 |
| ('ML-DSA-65', 'net')       |   7.5 |  6.9 |  5.6 |  4.1 |
| ('ML-DSA-87', 'total')     |   2.3 |  2.2 |  2.1 |  1.8 |
| ('ML-DSA-87', 'net')       |   5.3 |  5.0 |  4.3 |  3.4 |
| ('Falcon-1024', 'total')   |   3.2 |  3.1 |  2.8 |  2.4 |
| ('Falcon-1024', 'net')     |   7.7 |  7.1 |  5.8 |  4.2 |

## B6: per-cycle comparison with Nielsen et al. (2025)

Cycles = wall-clock time x nominal frequency (160 MHz here, 240 MHz in Nielsen). There is no cycle counter on either side; the ratio assumes time scales with the clock, which ignores differences in Flash wait states and cache between Xtensa and RISC-V. Ratio > 1: more cycles here. Nielsen's message size and number of repetitions are not stated in the paper.

| scheme        | op     | sample                    |   Nielsen_ms |   Nielsen_Mcycles |   ours_ms |   ours_Mcycles |   ratio |   ratio_ci_lo |   ratio_ci_hi |   time_ratio |
|:--------------|:-------|:--------------------------|-------------:|------------------:|----------:|---------------:|--------:|--------------:|--------------:|-------------:|
| ML-DSA-44     | Sign   | 256 B (reference)         |        62.00 |             14.88 |    619.18 |          99.07 |    6.66 |          6.44 |          6.88 |         9.99 |
| ML-DSA-44     | Sign   | pooled (time table)       |        62.00 |             14.88 |    642.58 |         102.81 |    6.91 |          6.75 |          7.07 |        10.36 |
| ML-DSA-44     | Sign   | size sweep only (9 sizes) |        62.00 |             14.88 |    668.58 |         106.97 |    7.19 |          6.95 |          7.43 |        10.78 |
| ML-DSA-44     | Sign   | 32 B (sweep)              |        62.00 |             14.88 |    596.97 |          95.52 |    6.42 |          5.80 |          7.08 |         9.63 |
| ML-DSA-44     | Sign   | median at 256 B           |        62.00 |             14.88 |    513.09 |          82.09 |    5.52 |        nan    |        nan    |         8.28 |
| Falcon-512    | KeyGen | 256 B (reference)         |      1400.00 |            336.00 |   8828.47 |        1412.56 |    4.20 |          3.99 |          4.43 |         6.31 |
| Falcon-512    | KeyGen | pooled (time table)       |      1400.00 |            336.00 |   8828.47 |        1412.56 |    4.20 |          3.99 |          4.43 |         6.31 |
| SPHINCS+-128f | Sign   | 256 B (reference)         |     14100.00 |           3384.00 |   5595.07 |         895.21 |    0.26 |          0.26 |          0.26 |         0.40 |
| SPHINCS+-128f | Sign   | pooled (time table)       |     14100.00 |           3384.00 |   5596.37 |         895.42 |    0.26 |          0.26 |          0.26 |         0.40 |

## Memory at 256 B (tab:memory)

Maximum of `HeapUsed` and `StackUsed` over all iterations at 256 B (KeyGen: all; ML-DSA-44 Sign: includes the 1000-sample tail block). `stack_mean_8192` is the mean of the 8192 B rows, which is what the thesis report and the earlier version of the table carried.

| scheme        | op     |    n |   heap_max |   heap_min |   stack_max |   stack_min |   stack_mean |   stack_mean_8192 |   stack_max_all_sizes |   heap_max_all_sizes |
|:--------------|:-------|-----:|-----------:|-----------:|------------:|------------:|-------------:|------------------:|----------------------:|---------------------:|
| ML-DSA-44     | KeyGen |   30 |       4236 |       4236 |       38273 |       38272 |      38272.0 |             nan   |                 38273 |                 4236 |
| ML-DSA-44     | Sign   | 1100 |        544 |        544 |       52064 |       52064 |      52064.0 |           52064.0 |                 52064 |                  544 |
| ML-DSA-44     | Verify |   30 |        544 |        544 |       36272 |       36272 |      36272.0 |           36272.0 |                 36272 |                  544 |
| Falcon-512    | KeyGen | 1000 |       2548 |       2548 |       17456 |       17440 |      17449.6 |             nan   |                 17456 |                 2548 |
| Falcon-512    | Sign   |   30 |        272 |        272 |       43392 |       43264 |      43346.7 |           43332.8 |                 43392 |                  272 |
| Falcon-512    | Verify |   30 |        272 |        272 |        4640 |        4640 |       4640.0 |            4640.0 |                  4640 |                  272 |
| SPHINCS+-128f | KeyGen |   30 |        300 |        300 |        3048 |        3048 |       3048.0 |             nan   |                  3048 |                  300 |
| SPHINCS+-128f | Sign   |   30 |        112 |        112 |        2592 |        2592 |       2592.0 |            2592.0 |                  2592 |                  112 |
| SPHINCS+-128f | Verify |   30 |        112 |        112 |        2880 |        2880 |       2880.0 |            2744.0 |                  2880 |                  112 |

## SLH-DSA (campaign 20260907_162949valido; 20260912_151758 for comparison only)

| campaign              | scheme        |   keygen_ms |   sign256_ms |   verify256_ms |   sign_mean9_ms |   verify_mean9_ms |
|:----------------------|:--------------|------------:|-------------:|---------------:|----------------:|------------------:|
| 20260907_162949valido | SLH-DSA-128f  |      131.63 |      3083.50 |         187.54 |         3085.15 |            188.48 |
| 20260907_162949valido | SPHINCS+-128f |      240.64 |      5620.86 |         317.82 |         5622.14 |            336.14 |
| 20260912_151758       | SLH-DSA-128f  |      131.62 |      3083.62 |         190.93 |         3084.99 |            186.32 |
| 20260912_151758       | SPHINCS+-128f |      240.73 |      5623.48 |         336.25 |         5624.77 |            338.95 |
