# Relatório de Benchmark PQC — ESP32-C6

_Captura: `20260624_085939` · idle de referência: **81.7 mW** · energia por E = P × t (método Lima 2025)_

Energia **total** usa a potência total (comparável ao baseline clássico); **líquida** desconta o idle (custo puro da cripto).


## LIBOQS_FALCON_1024

_Artefatos: assinatura **1462 B** · chave pública **1793 B** · chave privada **2305 B**_

_Potência média: **138.2 mW** (total) · **56.5 mW** (líquida)_


| Operação | N | Tempo méd (ms) | p95 (ms) | p99 (ms) | Heap (B) | Stack (B) | E_total (mWh) | E_líq (mWh) |
|---|--:|--:|--:|--:|--:|--:|--:|--:|
| KeyGen | 1000 | 16086.38 | 41609.63 | 66682.31 | 4468 | 34350 | 0.61770 | 0.25257 |
| Sign | 30 | 1193.34 | 1195.18 | 1195.51 | 272 | 84447 | 0.04582 | 0.01874 |
| Verify | 30 | 237.69 | 237.69 | 237.69 | 272 | 8736 | 0.00913 | 0.00373 |

## LIBOQS_FALCON_512

_Artefatos: assinatura **752 B** · chave pública **897 B** · chave privada **1281 B**_

_Potência média: **141.2 mW** (total) · **59.5 mW** (líquida)_


| Operação | N | Tempo méd (ms) | p95 (ms) | p99 (ms) | Heap (B) | Stack (B) | E_total (mWh) | E_líq (mWh) |
|---|--:|--:|--:|--:|--:|--:|--:|--:|
| KeyGen | 1000 | 8828.47 | 23664.60 | 35260.86 | 2548 | 17450 | 0.34628 | 0.14589 |
| Sign | 30 | 648.14 | 649.69 | 650.02 | 272 | 43333 | 0.02542 | 0.01071 |
| Verify | 30 | 207.04 | 207.04 | 207.04 | 272 | 4640 | 0.00812 | 0.00342 |

## LIBOQS_ML_DSA_44

_Artefatos: assinatura **2420 B** · chave pública **1312 B** · chave privada **2560 B**_

_Potência média: **141.4 mW** (total) · **59.7 mW** (líquida)_


| Operação | N | Tempo méd (ms) | p95 (ms) | p99 (ms) | Heap (B) | Stack (B) | E_total (mWh) | E_líq (mWh) |
|---|--:|--:|--:|--:|--:|--:|--:|--:|
| KeyGen | 30 | 300.46 | 305.34 | 306.61 | 4236 | 38272 | 0.01180 | 0.00498 |
| Sign | 100 | 829.35 | 1395.60 | 1744.35 | 544 | 52064 | 0.03257 | 0.01375 |
| Verify | 30 | 459.07 | 459.07 | 459.07 | 544 | 36272 | 0.01803 | 0.00761 |

## LIBOQS_ML_DSA_65

_Artefatos: assinatura **3309 B** · chave pública **1952 B** · chave privada **4032 B**_

_Potência média: **142.3 mW** (total) · **60.6 mW** (líquida)_


| Operação | N | Tempo méd (ms) | p95 (ms) | p99 (ms) | Heap (B) | Stack (B) | E_total (mWh) | E_líq (mWh) |
|---|--:|--:|--:|--:|--:|--:|--:|--:|
| KeyGen | 30 | 546.24 | 546.25 | 546.25 | 6348 | 60800 | 0.02160 | 0.00920 |
| Sign | 100 | 1063.32 | 1890.05 | 2214.40 | 544 | 79712 | 0.04204 | 0.01790 |
| Verify | 30 | 676.47 | 676.47 | 676.47 | 544 | 57808 | 0.02674 | 0.01139 |

## LIBOQS_ML_DSA_87

_Artefatos: assinatura **4627 B** · chave pública **2592 B** · chave privada **4896 B**_

_Potência média: **142.7 mW** (total) · **60.9 mW** (líquida)_


| Operação | N | Tempo méd (ms) | p95 (ms) | p99 (ms) | Heap (B) | Stack (B) | E_total (mWh) | E_líq (mWh) |
|---|--:|--:|--:|--:|--:|--:|--:|--:|
| KeyGen | 30 | 939.97 | 946.26 | 949.54 | 7852 | 97664 | 0.03725 | 0.01591 |
| Sign | 100 | 1626.51 | 2880.06 | 3335.52 | 544 | 122720 | 0.06445 | 0.02754 |
| Verify | 30 | 1071.90 | 1071.91 | 1071.91 | 544 | 92912 | 0.04248 | 0.01815 |

## LIBOQS_SPHINCS_SHA2_128F

_Artefatos: assinatura **17088 B** · chave pública **32 B** · chave privada **64 B**_

_Potência média: **131.7 mW** (total) · **50.0 mW** (líquida)_


| Operação | N | Tempo méd (ms) | p95 (ms) | p99 (ms) | Heap (B) | Stack (B) | E_total (mWh) | E_líq (mWh) |
|---|--:|--:|--:|--:|--:|--:|--:|--:|
| KeyGen | 30 | 239.85 | 239.82 | 240.57 | 300 | 3048 | 0.00878 | 0.00333 |
| Sign | 30 | 5601.68 | 5601.75 | 5601.99 | 112 | 2592 | 0.20494 | 0.07779 |
| Verify | 30 | 347.40 | 347.41 | 347.42 | 112 | 2744 | 0.01271 | 0.00482 |

## Sumário — energia total por operação (mWh)

| Algoritmo | KeyGen | Sign | Verify |
|---|--:|--:|--:|
| LIBOQS_FALCON_1024 | 0.61770 | 0.04582 | 0.00913 |
| LIBOQS_FALCON_512 | 0.34628 | 0.02542 | 0.00812 |
| LIBOQS_ML_DSA_44 | 0.01180 | 0.03257 | 0.01803 |
| LIBOQS_ML_DSA_65 | 0.02160 | 0.04204 | 0.02674 |
| LIBOQS_ML_DSA_87 | 0.03725 | 0.06445 | 0.04248 |
| LIBOQS_SPHINCS_SHA2_128F | 0.00878 | 0.20494 | 0.01271 |
