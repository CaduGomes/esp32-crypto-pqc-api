# Relatório de Benchmark PQC — ESP32-C6

_Captura: `20260614_183203` · idle de referência: **90.3 mW** · energia por E = P × t (método Lima 2025)_

Energia **total** usa a potência total (comparável ao baseline clássico); **líquida** desconta o idle (custo puro da cripto).


## LIBOQS_FALCON_1024

_Artefatos: assinatura **1462 B** · chave pública **1793 B** · chave privada **2305 B**_

_Potência média: **141.6 mW** (total) · **51.3 mW** (líquida)_


| Operação | N | Tempo méd (ms) | p95 (ms) | p99 (ms) | Heap (B) | Stack (B) | E_total (mWh) | E_líq (mWh) |
|---|--:|--:|--:|--:|--:|--:|--:|--:|
| KeyGen | 2 | 5161.70 | 6109.47 | 6193.71 | 4468 | 0 | 0.20300 | 0.07349 |
| Sign | 2 | 1194.84 | 1195.01 | 1195.02 | 272 | 0 | 0.04699 | 0.01701 |
| Verify | 2 | 237.54 | 237.58 | 237.58 | 272 | 0 | 0.00934 | 0.00338 |

## LIBOQS_FALCON_512

_Artefatos: assinatura **752 B** · chave pública **897 B** · chave privada **1281 B**_

_Potência média: **144.2 mW** (total) · **53.9 mW** (líquida)_


| Operação | N | Tempo méd (ms) | p95 (ms) | p99 (ms) | Heap (B) | Stack (B) | E_total (mWh) | E_líq (mWh) |
|---|--:|--:|--:|--:|--:|--:|--:|--:|
| KeyGen | 2 | 2814.42 | 3127.12 | 3154.91 | 2548 | 0 | 0.11275 | 0.04213 |
| Sign | 2 | 646.53 | 646.67 | 646.68 | 272 | 0 | 0.02590 | 0.00968 |
| Verify | 2 | 206.74 | 206.77 | 206.77 | 272 | 0 | 0.00828 | 0.00309 |

## LIBOQS_ML_DSA_44

_Artefatos: assinatura **2420 B** · chave pública **1312 B** · chave privada **2560 B**_

_Potência média: **150.4 mW** (total) · **60.1 mW** (líquida)_


| Operação | N | Tempo méd (ms) | p95 (ms) | p99 (ms) | Heap (B) | Stack (B) | E_total (mWh) | E_líq (mWh) |
|---|--:|--:|--:|--:|--:|--:|--:|--:|
| KeyGen | 2 | 306.94 | 309.51 | 309.73 | 4236 | 0 | 0.01283 | 0.00513 |
| Sign | 2 | 762.05 | 998.31 | 1019.31 | 544 | 0 | 0.03185 | 0.01273 |
| Verify | 2 | 458.78 | 458.79 | 458.79 | 544 | 0 | 0.01917 | 0.00766 |

## LIBOQS_ML_DSA_65

_Artefatos: assinatura **3309 B** · chave pública **1952 B** · chave privada **4032 B**_

_Potência média: **151.2 mW** (total) · **60.9 mW** (líquida)_


| Operação | N | Tempo méd (ms) | p95 (ms) | p99 (ms) | Heap (B) | Stack (B) | E_total (mWh) | E_líq (mWh) |
|---|--:|--:|--:|--:|--:|--:|--:|--:|
| KeyGen | 2 | 546.25 | 546.27 | 546.27 | 6348 | 0 | 0.02295 | 0.00924 |
| Sign | 2 | 933.91 | 1029.32 | 1037.81 | 544 | 0 | 0.03923 | 0.01580 |
| Verify | 2 | 676.01 | 676.02 | 676.02 | 544 | 0 | 0.02840 | 0.01144 |

## LIBOQS_ML_DSA_87

_Artefatos: assinatura **4627 B** · chave pública **2592 B** · chave privada **4896 B**_

_Potência média: **152.0 mW** (total) · **61.7 mW** (líquida)_


| Operação | N | Tempo méd (ms) | p95 (ms) | p99 (ms) | Heap (B) | Stack (B) | E_total (mWh) | E_líq (mWh) |
|---|--:|--:|--:|--:|--:|--:|--:|--:|
| KeyGen | 2 | 945.33 | 945.34 | 945.34 | 7852 | 0 | 0.03991 | 0.01620 |
| Sign | 2 | 1282.78 | 1415.67 | 1427.48 | 544 | 0 | 0.05416 | 0.02198 |
| Verify | 2 | 1071.98 | 1071.99 | 1071.99 | 544 | 0 | 0.04526 | 0.01837 |

## LIBOQS_SPHINCS_SHA2_128F

_Artefatos: assinatura **17088 B** · chave pública **32 B** · chave privada **64 B**_

_Potência média: **140.5 mW** (total) · **50.2 mW** (líquida)_


| Operação | N | Tempo méd (ms) | p95 (ms) | p99 (ms) | Heap (B) | Stack (B) | E_total (mWh) | E_líq (mWh) |
|---|--:|--:|--:|--:|--:|--:|--:|--:|
| KeyGen | 2 | 241.15 | 241.64 | 241.68 | 300 | 0 | 0.00941 | 0.00336 |
| Sign | 2 | 5612.98 | 5613.25 | 5613.27 | 112 | 0 | 0.21913 | 0.07829 |
| Verify | 2 | 332.94 | 332.98 | 332.99 | 112 | 0 | 0.01300 | 0.00464 |

## Sumário — energia total por operação (mWh)

| Algoritmo | KeyGen | Sign | Verify |
|---|--:|--:|--:|
| LIBOQS_FALCON_1024 | 0.20300 | 0.04699 | 0.00934 |
| LIBOQS_FALCON_512 | 0.11275 | 0.02590 | 0.00828 |
| LIBOQS_ML_DSA_44 | 0.01283 | 0.03185 | 0.01917 |
| LIBOQS_ML_DSA_65 | 0.02295 | 0.03923 | 0.02840 |
| LIBOQS_ML_DSA_87 | 0.03991 | 0.05416 | 0.04526 |
| LIBOQS_SPHINCS_SHA2_128F | 0.00941 | 0.21913 | 0.01300 |
