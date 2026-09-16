# Relatório de Benchmark PQC — ESP32-C6

_Captura: `20260624_085939` · idle de referência: **81.7 mW** · energia por E = P × t (método Lima 2025)_

Energia **total** usa a potência total (comparável ao baseline clássico); **líquida** desconta o idle (custo puro da cripto).

Linhas KeyGen/Sign/Verify agregam os 9 tamanhos de mensagem com peso igual por tamanho (bloco de cauda excluído); a linha **Sign (cauda 256 B)** traz o bloco TailFixed256 (N alto, p95/p99 com IC estreito).


## LIBOQS_ML_DSA_44

_Artefatos: assinatura **2420 B** · chave pública **1312 B** · chave privada **2560 B**_

_Potência média: **141.4 mW** (total) · **59.7 mW** (líquida)_


| Operação | N | Tempo méd (ms) | p95 (ms) | p99 (ms) | Heap (B) | Stack (B) | E_total (mWh) | E_líq (mWh) |
|---|--:|--:|--:|--:|--:|--:|--:|--:|
| KeyGen | 30 | 300.46 | 305.34 | 306.61 | 4236 | 38272 | 0.01180 | 0.00498 |
| Sign | 900 | 668.58 | 1382.91 | 1826.15 | 544 | 52064 | 0.02626 | 0.01108 |
| Sign (cauda 256 B) | 1000 | 619.18 | 1219.45 | 1754.54 | 544 | 52064 | 0.02432 | 0.01026 |
| Verify | 270 | 327.53 | 459.07 | 459.07 | 544 | 36272 | 0.01286 | 0.00543 |

## LIBOQS_FALCON_512

_Artefatos: assinatura **752 B** · chave pública **897 B** · chave privada **1281 B**_

_Potência média: **141.2 mW** (total) · **59.5 mW** (líquida)_


| Operação | N | Tempo méd (ms) | p95 (ms) | p99 (ms) | Heap (B) | Stack (B) | E_total (mWh) | E_líq (mWh) |
|---|--:|--:|--:|--:|--:|--:|--:|--:|
| KeyGen | 1000 | 8828.47 | 23664.60 | 35260.86 | 2548 | 17450 | 0.34628 | 0.14589 |
| Sign | 270 | 515.06 | 648.23 | 649.23 | 272 | 43345 | 0.02020 | 0.00851 |
| Verify | 270 | 73.89 | 207.04 | 207.04 | 272 | 4640 | 0.00290 | 0.00122 |

## LIBOQS_SPHINCS_SHA2_128F

_Artefatos: assinatura **17088 B** · chave pública **32 B** · chave privada **64 B**_

_Potência média: **131.7 mW** (total) · **50.0 mW** (líquida)_


| Operação | N | Tempo méd (ms) | p95 (ms) | p99 (ms) | Heap (B) | Stack (B) | E_total (mWh) | E_líq (mWh) |
|---|--:|--:|--:|--:|--:|--:|--:|--:|
| KeyGen | 30 | 239.85 | 239.82 | 240.57 | 300 | 3048 | 0.00878 | 0.00333 |
| Sign | 270 | 5596.37 | 5601.68 | 5601.70 | 112 | 2592 | 0.20475 | 0.07772 |
| Verify | 270 | 335.89 | 347.41 | 347.41 | 112 | 2804 | 0.01229 | 0.00466 |

## LIBOQS_ML_DSA_65

_Artefatos: assinatura **3309 B** · chave pública **1952 B** · chave privada **4032 B**_

_Potência média: **142.3 mW** (total) · **60.6 mW** (líquida)_


| Operação | N | Tempo méd (ms) | p95 (ms) | p99 (ms) | Heap (B) | Stack (B) | E_total (mWh) | E_líq (mWh) |
|---|--:|--:|--:|--:|--:|--:|--:|--:|
| KeyGen | 30 | 546.24 | 546.25 | 546.25 | 6348 | 60800 | 0.02160 | 0.00920 |
| Sign | 900 | 1015.18 | 2041.31 | 2801.74 | 544 | 79712 | 0.04013 | 0.01709 |
| Sign (cauda 256 B) | 1000 | 985.50 | 1939.44 | 2575.18 | 544 | 79712 | 0.03896 | 0.01659 |
| Verify | 270 | 544.93 | 676.47 | 676.47 | 544 | 57808 | 0.02154 | 0.00917 |

## LIBOQS_ML_DSA_87

_Artefatos: assinatura **4627 B** · chave pública **2592 B** · chave privada **4896 B**_

_Potência média: **142.7 mW** (total) · **60.9 mW** (líquida)_


| Operação | N | Tempo méd (ms) | p95 (ms) | p99 (ms) | Heap (B) | Stack (B) | E_total (mWh) | E_líq (mWh) |
|---|--:|--:|--:|--:|--:|--:|--:|--:|
| KeyGen | 30 | 939.97 | 946.26 | 949.54 | 7852 | 97664 | 0.03725 | 0.01591 |
| Sign | 900 | 1433.78 | 2436.74 | 3087.05 | 544 | 122720 | 0.05682 | 0.02427 |
| Sign (cauda 256 B) | 1000 | 1400.51 | 2421.28 | 3155.15 | 544 | 122720 | 0.05550 | 0.02371 |
| Verify | 270 | 940.37 | 1071.90 | 1071.90 | 544 | 92912 | 0.03726 | 0.01592 |

## LIBOQS_FALCON_1024

_Artefatos: assinatura **1462 B** · chave pública **1793 B** · chave privada **2305 B**_

_Potência média: **138.2 mW** (total) · **56.5 mW** (líquida)_


| Operação | N | Tempo méd (ms) | p95 (ms) | p99 (ms) | Heap (B) | Stack (B) | E_total (mWh) | E_líq (mWh) |
|---|--:|--:|--:|--:|--:|--:|--:|--:|
| KeyGen | 1000 | 16086.38 | 41609.63 | 66682.31 | 4468 | 34350 | 0.61770 | 0.25257 |
| Sign | 270 | 1060.28 | 1193.28 | 1194.83 | 272 | 84442 | 0.04071 | 0.01665 |
| Verify | 270 | 104.54 | 237.69 | 237.69 | 272 | 8736 | 0.00401 | 0.00164 |

## Sumário — energia total por operação (mWh)

| Algoritmo | KeyGen | Sign | Verify |
|---|--:|--:|--:|
| LIBOQS_ML_DSA_44 | 0.01180 | 0.02626 | 0.01286 |
| LIBOQS_FALCON_512 | 0.34628 | 0.02020 | 0.00290 |
| LIBOQS_SPHINCS_SHA2_128F | 0.00878 | 0.20475 | 0.01229 |
| LIBOQS_ML_DSA_65 | 0.02160 | 0.04013 | 0.02154 |
| LIBOQS_ML_DSA_87 | 0.03725 | 0.05682 | 0.03726 |
| LIBOQS_FALCON_1024 | 0.61770 | 0.04071 | 0.00401 |
