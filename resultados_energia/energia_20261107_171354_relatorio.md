# Relatório de Benchmark PQC — ESP32-C6

_Captura: `20261107_171354` · idle de referência: **90.1 mW** · energia por E = P × t (método Lima 2025)_

Energia **total** usa a potência total (comparável ao baseline clássico); **líquida** desconta o idle (custo puro da cripto).

Linhas KeyGen/Sign/Verify agregam os 9 tamanhos de mensagem com peso igual por tamanho (bloco de cauda excluído); a linha **Sign (cauda 256 B)** traz o bloco TailFixed256 (N alto, p95/p99 com IC estreito).


## MBEDTLS_ECDSA_P256_SHA256

_Potência média: **125.5 mW** (total) · **35.5 mW** (líquida)_


| Operação | N | Tempo méd (ms) | p95 (ms) | p99 (ms) | Heap (B) | Stack (B) | E_total (mWh) | E_líq (mWh) |
|---|--:|--:|--:|--:|--:|--:|--:|--:|
| KeyGen | 10 | 18.72 | 19.01 | 19.13 | 16200 | 1832 | 0.00065 | 0.00018 |
| Sign | 90 | 23.35 | 23.93 | 24.18 | 15496 | 1408 | 0.00081 | 0.00023 |
| Verify | 90 | 36.17 | 36.86 | 36.91 | 15496 | 1388 | 0.00126 | 0.00036 |

## WOLFSSL_LIB_ECDSA_P256_SHA256

_Potência média: **132.8 mW** (total) · **42.7 mW** (líquida)_


| Operação | N | Tempo méd (ms) | p95 (ms) | p99 (ms) | Heap (B) | Stack (B) | E_total (mWh) | E_líq (mWh) |
|---|--:|--:|--:|--:|--:|--:|--:|--:|
| KeyGen | 10 | 14.07 | 14.47 | 14.77 | 1328 | 564 | 0.00052 | 0.00017 |
| Sign | 90 | 22.17 | 23.09 | 23.17 | 1900 | 708 | 0.00082 | 0.00026 |
| Verify | 90 | 52.28 | 53.41 | 53.44 | 9980 | 716 | 0.00193 | 0.00062 |

## MICROECC_LIB_ECDSA_P256_SHA256

_Potência média: **138.4 mW** (total) · **48.4 mW** (líquida)_


| Operação | N | Tempo méd (ms) | p95 (ms) | p99 (ms) | Heap (B) | Stack (B) | E_total (mWh) | E_líq (mWh) |
|---|--:|--:|--:|--:|--:|--:|--:|--:|
| KeyGen | 10 | 128.15 | 128.25 | 128.27 | 128 | 688 | 0.00493 | 0.00172 |
| Sign | 90 | 136.24 | 136.65 | 136.76 | 48 | 736 | 0.00524 | 0.00183 |
| Verify | 90 | 145.28 | 147.72 | 147.73 | 48 | 720 | 0.00559 | 0.00195 |

## WOLFSSL_LIB_EDDSA_25519

_Potência média: **131.4 mW** (total) · **41.3 mW** (líquida)_


| Operação | N | Tempo méd (ms) | p95 (ms) | p99 (ms) | Heap (B) | Stack (B) | E_total (mWh) | E_líq (mWh) |
|---|--:|--:|--:|--:|--:|--:|--:|--:|
| KeyGen | 10 | 18.13 | 18.20 | 18.20 | 448 | 1536 | 0.00066 | 0.00021 |
| Sign | 90 | 20.46 | 32.55 | 32.58 | 144 | 1880 | 0.00075 | 0.00023 |
| Verify | 90 | 34.52 | 40.89 | 41.02 | 2368 | 1743 | 0.00126 | 0.00040 |

## MBEDTLS_RSA_2048_SHA256

_Potência média: **121.8 mW** (total) · **31.8 mW** (líquida)_


| Operação | N | Tempo méd (ms) | p95 (ms) | p99 (ms) | Heap (B) | Stack (B) | E_total (mWh) | E_líq (mWh) |
|---|--:|--:|--:|--:|--:|--:|--:|--:|
| KeyGen | 10 | 7082.32 | 12134.92 | 12284.08 | 16200 | 1832 | 0.23971 | 0.06255 |
| Sign | 90 | 346.18 | 346.03 | 373.39 | 13186 | 1405 | 0.01172 | 0.00306 |
| Verify | 90 | 37.55 | 37.93 | 38.01 | 13168 | 1388 | 0.00127 | 0.00033 |

## Sumário — energia total por operação (mWh)

| Algoritmo | KeyGen | Sign | Verify |
|---|--:|--:|--:|
| MBEDTLS_ECDSA_P256_SHA256 | 0.00065 | 0.00081 | 0.00126 |
| WOLFSSL_LIB_ECDSA_P256_SHA256 | 0.00052 | 0.00082 | 0.00193 |
| MICROECC_LIB_ECDSA_P256_SHA256 | 0.00493 | 0.00524 | 0.00559 |
| WOLFSSL_LIB_EDDSA_25519 | 0.00066 | 0.00075 | 0.00126 |
| MBEDTLS_RSA_2048_SHA256 | 0.23971 | 0.01172 | 0.00127 |
