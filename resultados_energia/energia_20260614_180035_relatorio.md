# Relatório de Benchmark PQC — ESP32-C6

_Captura: `20260614_180035` · idle de referência: **90.7 mW** · energia por E = P × t (método Lima 2025)_

Energia **total** usa a potência total (comparável ao baseline clássico); **líquida** desconta o idle (custo puro da cripto).


## LIBOQS_FALCON_1024

_Artefatos: assinatura **1462 B** · chave pública **1793 B** · chave privada **2305 B**_

_Potência média: **146.7 mW** (total) · **56.1 mW** (líquida)_


| Operação | N | Tempo méd (ms) | p95 (ms) | p99 (ms) | Heap (B) | Stack (B) | E_total (mWh) | E_líq (mWh) |
|---|--:|--:|--:|--:|--:|--:|--:|--:|
| KeyGen | 2 | 12626.03 | 16013.60 | 16314.72 | 4468 | 0 | 0.51468 | 0.19667 |
| Sign | 2 | 1194.57 | 1194.61 | 1194.61 | 272 | 0 | 0.04869 | 0.01861 |
| Verify | 2 | 235.86 | 235.90 | 235.90 | 272 | 0 | 0.00961 | 0.00367 |

## LIBOQS_FALCON_512

_Artefatos: assinatura **752 B** · chave pública **897 B** · chave privada **1281 B**_

_Potência média: **149.2 mW** (total) · **58.5 mW** (líquida)_


| Operação | N | Tempo méd (ms) | p95 (ms) | p99 (ms) | Heap (B) | Stack (B) | E_total (mWh) | E_líq (mWh) |
|---|--:|--:|--:|--:|--:|--:|--:|--:|
| KeyGen | 2 | 16743.81 | 28960.80 | 30046.76 | 2548 | 0 | 0.69384 | 0.27213 |
| Sign | 2 | 645.03 | 645.47 | 645.51 | 272 | 0 | 0.02673 | 0.01048 |
| Verify | 2 | 205.03 | 205.06 | 205.06 | 272 | 0 | 0.00850 | 0.00333 |

## LIBOQS_FALCON_PADDED_1024

_Artefatos: assinatura **1280 B** · chave pública **1793 B** · chave privada **2305 B**_

_Potência média: **146.1 mW** (total) · **55.5 mW** (líquida)_


| Operação | N | Tempo méd (ms) | p95 (ms) | p99 (ms) | Heap (B) | Stack (B) | E_total (mWh) | E_líq (mWh) |
|---|--:|--:|--:|--:|--:|--:|--:|--:|
| KeyGen | 2 | 9978.20 | 13727.74 | 14061.04 | 4468 | 0 | 0.40508 | 0.15377 |
| Sign | 2 | 1193.82 | 1193.94 | 1193.95 | 272 | 0 | 0.04846 | 0.01840 |
| Verify | 2 | 235.83 | 235.87 | 235.87 | 272 | 0 | 0.00957 | 0.00363 |

## LIBOQS_FALCON_PADDED_512

_Artefatos: assinatura **666 B** · chave pública **897 B** · chave privada **1281 B**_

_Potência média: **146.6 mW** (total) · **55.9 mW** (líquida)_


| Operação | N | Tempo méd (ms) | p95 (ms) | p99 (ms) | Heap (B) | Stack (B) | E_total (mWh) | E_líq (mWh) |
|---|--:|--:|--:|--:|--:|--:|--:|--:|
| KeyGen | 2 | 6530.72 | 7422.69 | 7501.98 | 2548 | 0 | 0.26587 | 0.10138 |
| Sign | 2 | 646.23 | 647.23 | 647.31 | 272 | 0 | 0.02631 | 0.01003 |
| Verify | 2 | 205.04 | 205.07 | 205.07 | 272 | 0 | 0.00835 | 0.00318 |

## LIBOQS_ML_DSA_44

_Artefatos: assinatura **2420 B** · chave pública **1312 B** · chave privada **2560 B**_

_Potência média: **150.3 mW** (total) · **59.6 mW** (líquida)_


| Operação | N | Tempo méd (ms) | p95 (ms) | p99 (ms) | Heap (B) | Stack (B) | E_total (mWh) | E_líq (mWh) |
|---|--:|--:|--:|--:|--:|--:|--:|--:|
| KeyGen | 2 | 304.35 | 304.36 | 304.36 | 4236 | 0 | 0.01271 | 0.00504 |
| Sign | 2 | 853.45 | 1015.00 | 1029.36 | 544 | 0 | 0.03564 | 0.01414 |
| Verify | 2 | 458.90 | 458.90 | 458.90 | 544 | 0 | 0.01916 | 0.00760 |

## LIBOQS_ML_DSA_65

_Artefatos: assinatura **3309 B** · chave pública **1952 B** · chave privada **4032 B**_

_Potência média: **150.7 mW** (total) · **60.1 mW** (líquida)_


| Operação | N | Tempo méd (ms) | p95 (ms) | p99 (ms) | Heap (B) | Stack (B) | E_total (mWh) | E_líq (mWh) |
|---|--:|--:|--:|--:|--:|--:|--:|--:|
| KeyGen | 2 | 546.70 | 546.71 | 546.71 | 6348 | 0 | 0.02289 | 0.00912 |
| Sign | 2 | 878.89 | 1021.18 | 1033.82 | 544 | 0 | 0.03680 | 0.01467 |
| Verify | 2 | 676.37 | 676.37 | 676.37 | 544 | 0 | 0.02832 | 0.01129 |

## LIBOQS_ML_DSA_87

_Artefatos: assinatura **4627 B** · chave pública **2592 B** · chave privada **4896 B**_

_Potência média: **151.8 mW** (total) · **61.1 mW** (líquida)_


| Operação | N | Tempo méd (ms) | p95 (ms) | p99 (ms) | Heap (B) | Stack (B) | E_total (mWh) | E_líq (mWh) |
|---|--:|--:|--:|--:|--:|--:|--:|--:|
| KeyGen | 2 | 937.58 | 937.59 | 937.59 | 7852 | 0 | 0.03954 | 0.01592 |
| Sign | 2 | 1207.59 | 1272.15 | 1277.89 | 544 | 0 | 0.05092 | 0.02051 |
| Verify | 2 | 1072.60 | 1072.61 | 1072.61 | 544 | 0 | 0.04523 | 0.01821 |

## LIBOQS_SPHINCS_SHA2_128F

_Artefatos: assinatura **17088 B** · chave pública **32 B** · chave privada **64 B**_

_Potência média: **139.8 mW** (total) · **49.1 mW** (líquida)_


| Operação | N | Tempo méd (ms) | p95 (ms) | p99 (ms) | Heap (B) | Stack (B) | E_total (mWh) | E_líq (mWh) |
|---|--:|--:|--:|--:|--:|--:|--:|--:|
| KeyGen | 2 | 241.15 | 241.65 | 241.69 | 300 | 0 | 0.00936 | 0.00329 |
| Sign | 2 | 5612.97 | 5613.23 | 5613.26 | 112 | 0 | 0.21791 | 0.07654 |
| Verify | 2 | 332.16 | 332.20 | 332.20 | 112 | 0 | 0.01290 | 0.00453 |

## Sumário — energia total por operação (mWh)

| Algoritmo | KeyGen | Sign | Verify |
|---|--:|--:|--:|
| LIBOQS_FALCON_1024 | 0.51468 | 0.04869 | 0.00961 |
| LIBOQS_FALCON_512 | 0.69384 | 0.02673 | 0.00850 |
| LIBOQS_FALCON_PADDED_1024 | 0.40508 | 0.04846 | 0.00957 |
| LIBOQS_FALCON_PADDED_512 | 0.26587 | 0.02631 | 0.00835 |
| LIBOQS_ML_DSA_44 | 0.01271 | 0.03564 | 0.01916 |
| LIBOQS_ML_DSA_65 | 0.02289 | 0.03680 | 0.02832 |
| LIBOQS_ML_DSA_87 | 0.03954 | 0.05092 | 0.04523 |
| LIBOQS_SPHINCS_SHA2_128F | 0.00936 | 0.21791 | 0.01290 |
