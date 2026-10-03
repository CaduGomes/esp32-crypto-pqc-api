# Relatório de Benchmark PQC — ESP32-C6

_Captura: `20260623_165323` · idle de referência: **81.3 mW** · energia por E = P × t (método Lima 2025)_

Energia **total** usa a potência total (comparável ao baseline clássico); **líquida** desconta o idle (custo puro da cripto).


## LIBOQS_FALCON_1024

_Artefatos: assinatura **1462 B** · chave pública **1793 B** · chave privada **2305 B**_

_Potência média: **135.3 mW** (total) · **54.1 mW** (líquida)_


| Operação | N | Tempo méd (ms) | p95 (ms) | p99 (ms) | Heap (B) | Stack (B) | E_total (mWh) | E_líq (mWh) |
|---|--:|--:|--:|--:|--:|--:|--:|--:|
| KeyGen | 10 | 15215.94 | 33993.27 | 40901.52 | 4468 | 34350 | 0.57204 | 0.22852 |
| Sign | 10 | 1194.94 | 1196.03 | 1196.05 | 272 | 84442 | 0.04492 | 0.01795 |
| Verify | 10 | 237.32 | 237.32 | 237.32 | 272 | 8736 | 0.00892 | 0.00356 |

## LIBOQS_FALCON_512

_Artefatos: assinatura **752 B** · chave pública **897 B** · chave privada **1281 B**_

_Potência média: **136.4 mW** (total) · **55.1 mW** (líquida)_


| Operação | N | Tempo méd (ms) | p95 (ms) | p99 (ms) | Heap (B) | Stack (B) | E_total (mWh) | E_líq (mWh) |
|---|--:|--:|--:|--:|--:|--:|--:|--:|
| KeyGen | 10 | 7443.54 | 19960.67 | 27687.01 | 2548 | 17446 | 0.28206 | 0.11402 |
| Sign | 10 | 646.69 | 647.59 | 647.87 | 272 | 43354 | 0.02451 | 0.00991 |
| Verify | 10 | 206.50 | 206.51 | 206.51 | 272 | 4640 | 0.00783 | 0.00316 |

## LIBOQS_ML_DSA_44

_Artefatos: assinatura **2420 B** · chave pública **1312 B** · chave privada **2560 B**_

_Potência média: **140.2 mW** (total) · **58.9 mW** (líquida)_


| Operação | N | Tempo méd (ms) | p95 (ms) | p99 (ms) | Heap (B) | Stack (B) | E_total (mWh) | E_líq (mWh) |
|---|--:|--:|--:|--:|--:|--:|--:|--:|
| KeyGen | 10 | 303.23 | 310.33 | 312.37 | 4236 | 38272 | 0.01181 | 0.00496 |
| Sign | 10 | 1097.75 | 2220.00 | 2251.44 | 544 | 52064 | 0.04276 | 0.01797 |
| Verify | 10 | 458.91 | 458.91 | 458.91 | 544 | 36272 | 0.01787 | 0.00751 |

## LIBOQS_ML_DSA_65

_Artefatos: assinatura **3309 B** · chave pública **1952 B** · chave privada **4032 B**_

_Potência média: **140.4 mW** (total) · **59.1 mW** (líquida)_


| Operação | N | Tempo méd (ms) | p95 (ms) | p99 (ms) | Heap (B) | Stack (B) | E_total (mWh) | E_líq (mWh) |
|---|--:|--:|--:|--:|--:|--:|--:|--:|
| KeyGen | 10 | 546.71 | 546.72 | 546.74 | 6348 | 60800 | 0.02132 | 0.00898 |
| Sign | 10 | 1027.50 | 1676.60 | 2093.15 | 544 | 79712 | 0.04008 | 0.01688 |
| Verify | 10 | 676.37 | 676.38 | 676.38 | 544 | 57808 | 0.02638 | 0.01111 |

## LIBOQS_ML_DSA_87

_Artefatos: assinatura **4627 B** · chave pública **2592 B** · chave privada **4896 B**_

_Potência média: **141.2 mW** (total) · **59.9 mW** (líquida)_


| Operação | N | Tempo méd (ms) | p95 (ms) | p99 (ms) | Heap (B) | Stack (B) | E_total (mWh) | E_líq (mWh) |
|---|--:|--:|--:|--:|--:|--:|--:|--:|
| KeyGen | 10 | 940.13 | 946.10 | 946.10 | 7852 | 97664 | 0.03687 | 0.01565 |
| Sign | 10 | 1687.24 | 2582.99 | 2583.04 | 544 | 122720 | 0.06617 | 0.02808 |
| Verify | 10 | 1072.61 | 1072.61 | 1072.61 | 544 | 92912 | 0.04207 | 0.01785 |

## LIBOQS_SPHINCS_SHA2_128F

_Artefatos: assinatura **17088 B** · chave pública **32 B** · chave privada **64 B**_

_Potência média: **130.2 mW** (total) · **48.9 mW** (líquida)_


| Operação | N | Tempo méd (ms) | p95 (ms) | p99 (ms) | Heap (B) | Stack (B) | E_total (mWh) | E_líq (mWh) |
|---|--:|--:|--:|--:|--:|--:|--:|--:|
| KeyGen | 10 | 240.71 | 241.22 | 241.60 | 300 | 3048 | 0.00870 | 0.00327 |
| Sign | 10 | 5612.63 | 5612.95 | 5613.18 | 112 | 2592 | 0.20293 | 0.07622 |
| Verify | 10 | 338.47 | 338.58 | 338.65 | 112 | 2744 | 0.01224 | 0.00460 |

## Sumário — energia total por operação (mWh)

| Algoritmo | KeyGen | Sign | Verify |
|---|--:|--:|--:|
| LIBOQS_FALCON_1024 | 0.57204 | 0.04492 | 0.00892 |
| LIBOQS_FALCON_512 | 0.28206 | 0.02451 | 0.00783 |
| LIBOQS_ML_DSA_44 | 0.01181 | 0.04276 | 0.01787 |
| LIBOQS_ML_DSA_65 | 0.02132 | 0.04008 | 0.02638 |
| LIBOQS_ML_DSA_87 | 0.03687 | 0.06617 | 0.04207 |
| LIBOQS_SPHINCS_SHA2_128F | 0.00870 | 0.20293 | 0.01224 |
