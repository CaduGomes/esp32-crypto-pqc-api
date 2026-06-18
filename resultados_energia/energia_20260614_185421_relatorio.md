# Relatório de Benchmark PQC — ESP32-C6

_Captura: `20260614_185421` · idle de referência: **90.0 mW** · energia por E = P × t (método Lima 2025)_

Energia **total** usa a potência total (comparável ao baseline clássico); **líquida** desconta o idle (custo puro da cripto).


## LIBOQS_FALCON_1024

_Artefatos: assinatura **1462 B** · chave pública **1793 B** · chave privada **2305 B**_

_Potência média: **147.0 mW** (total) · **57.0 mW** (líquida)_


| Operação | N | Tempo méd (ms) | p95 (ms) | p99 (ms) | Heap (B) | Stack (B) | E_total (mWh) | E_líq (mWh) |
|---|--:|--:|--:|--:|--:|--:|--:|--:|
| KeyGen | 10 | 22372.81 | 43307.78 | 52638.93 | 4468 | 0 | 0.91363 | 0.35411 |
| Sign | 10 | 1194.65 | 1195.70 | 1195.95 | 272 | 0 | 0.04879 | 0.01891 |
| Verify | 10 | 236.03 | 236.07 | 236.10 | 272 | 0 | 0.00964 | 0.00374 |

## LIBOQS_FALCON_512

_Artefatos: assinatura **752 B** · chave pública **897 B** · chave privada **1281 B**_

_Potência média: **147.5 mW** (total) · **57.4 mW** (líquida)_


| Operação | N | Tempo méd (ms) | p95 (ms) | p99 (ms) | Heap (B) | Stack (B) | E_total (mWh) | E_líq (mWh) |
|---|--:|--:|--:|--:|--:|--:|--:|--:|
| KeyGen | 10 | 9524.62 | 26860.25 | 34639.37 | 2548 | 0 | 0.39015 | 0.15195 |
| Sign | 10 | 645.71 | 646.68 | 646.70 | 272 | 0 | 0.02645 | 0.01030 |
| Verify | 10 | 205.19 | 205.22 | 205.24 | 272 | 0 | 0.00841 | 0.00327 |

## LIBOQS_ML_DSA_44

_Artefatos: assinatura **2420 B** · chave pública **1312 B** · chave privada **2560 B**_

_Potência média: **150.8 mW** (total) · **60.7 mW** (líquida)_


| Operação | N | Tempo méd (ms) | p95 (ms) | p99 (ms) | Heap (B) | Stack (B) | E_total (mWh) | E_líq (mWh) |
|---|--:|--:|--:|--:|--:|--:|--:|--:|
| KeyGen | 10 | 301.03 | 309.12 | 312.19 | 4236 | 0 | 0.01261 | 0.00508 |
| Sign | 10 | 967.08 | 1477.92 | 1542.95 | 544 | 0 | 0.04050 | 0.01632 |
| Verify | 10 | 459.11 | 459.11 | 459.11 | 544 | 0 | 0.01923 | 0.00775 |

## LIBOQS_ML_DSA_65

_Artefatos: assinatura **3309 B** · chave pública **1952 B** · chave privada **4032 B**_

_Potência média: **151.0 mW** (total) · **61.0 mW** (líquida)_


| Operação | N | Tempo méd (ms) | p95 (ms) | p99 (ms) | Heap (B) | Stack (B) | E_total (mWh) | E_líq (mWh) |
|---|--:|--:|--:|--:|--:|--:|--:|--:|
| KeyGen | 10 | 546.83 | 546.85 | 546.86 | 6348 | 0 | 0.02294 | 0.00926 |
| Sign | 10 | 1166.13 | 1868.01 | 2135.92 | 544 | 0 | 0.04891 | 0.01975 |
| Verify | 10 | 676.59 | 676.59 | 676.59 | 544 | 0 | 0.02838 | 0.01146 |

## LIBOQS_ML_DSA_87

_Artefatos: assinatura **4627 B** · chave pública **2592 B** · chave privada **4896 B**_

_Potência média: **151.7 mW** (total) · **61.7 mW** (líquida)_


| Operação | N | Tempo méd (ms) | p95 (ms) | p99 (ms) | Heap (B) | Stack (B) | E_total (mWh) | E_líq (mWh) |
|---|--:|--:|--:|--:|--:|--:|--:|--:|
| KeyGen | 10 | 939.52 | 943.21 | 943.21 | 7852 | 0 | 0.03960 | 0.01610 |
| Sign | 10 | 1617.33 | 2156.03 | 2157.54 | 544 | 0 | 0.06817 | 0.02772 |
| Verify | 10 | 1072.65 | 1072.65 | 1072.65 | 544 | 0 | 0.04521 | 0.01839 |

## LIBOQS_SPHINCS_SHA2_128F

_Artefatos: assinatura **17088 B** · chave pública **32 B** · chave privada **64 B**_

_Potência média: **140.4 mW** (total) · **50.4 mW** (líquida)_


| Operação | N | Tempo méd (ms) | p95 (ms) | p99 (ms) | Heap (B) | Stack (B) | E_total (mWh) | E_líq (mWh) |
|---|--:|--:|--:|--:|--:|--:|--:|--:|
| KeyGen | 10 | 240.71 | 241.21 | 241.60 | 300 | 0 | 0.00939 | 0.00337 |
| Sign | 10 | 5612.66 | 5613.00 | 5613.20 | 112 | 0 | 0.21891 | 0.07855 |
| Verify | 10 | 334.46 | 334.53 | 334.56 | 112 | 0 | 0.01305 | 0.00468 |

## Sumário — energia total por operação (mWh)

| Algoritmo | KeyGen | Sign | Verify |
|---|--:|--:|--:|
| LIBOQS_FALCON_1024 | 0.91363 | 0.04879 | 0.00964 |
| LIBOQS_FALCON_512 | 0.39015 | 0.02645 | 0.00841 |
| LIBOQS_ML_DSA_44 | 0.01261 | 0.04050 | 0.01923 |
| LIBOQS_ML_DSA_65 | 0.02294 | 0.04891 | 0.02838 |
| LIBOQS_ML_DSA_87 | 0.03960 | 0.06817 | 0.04521 |
| LIBOQS_SPHINCS_SHA2_128F | 0.00939 | 0.21891 | 0.01305 |
