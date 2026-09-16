# Relatório de Benchmark PQC — ESP32-C6

_Captura: `20260623_124610` · idle de referência: **82.1 mW** · energia por E = P × t (método Lima 2025)_

Energia **total** usa a potência total (comparável ao baseline clássico); **líquida** desconta o idle (custo puro da cripto).


## MBEDTLS_ECDSA_P256_SHA256

_Potência média: **119.5 mW** (total) · **37.5 mW** (líquida)_


| Operação | N | Tempo méd (ms) | p95 (ms) | p99 (ms) | Heap (B) | Stack (B) | E_total (mWh) | E_líq (mWh) |
|---|--:|--:|--:|--:|--:|--:|--:|--:|
| KeyGen | 10 | 23.17 | 23.54 | 23.73 | 16204 | 7328 | 0.00077 | 0.00024 |
| Sign | 10 | 27.79 | 28.09 | 28.19 | 15500 | 5616 | 0.00092 | 0.00029 |
| Verify | 10 | 40.30 | 40.41 | 40.48 | 15500 | 5552 | 0.00134 | 0.00042 |

## MBEDTLS_RSA_2048_SHA256

_Potência média: **114.1 mW** (total) · **32.0 mW** (líquida)_


| Operação | N | Tempo méd (ms) | p95 (ms) | p99 (ms) | Heap (B) | Stack (B) | E_total (mWh) | E_líq (mWh) |
|---|--:|--:|--:|--:|--:|--:|--:|--:|
| KeyGen | 10 | 5714.04 | 12626.14 | 15492.06 | 16204 | 7328 | 0.18113 | 0.05086 |
| Sign | 10 | 341.69 | 343.90 | 344.41 | 12896 | 5632 | 0.01083 | 0.00304 |
| Verify | 10 | 42.00 | 42.08 | 42.12 | 12896 | 5552 | 0.00133 | 0.00037 |

## MICROECC_LIB_ECDSA_P256_SHA256

_Potência média: **131.4 mW** (total) · **49.4 mW** (líquida)_


| Operação | N | Tempo méd (ms) | p95 (ms) | p99 (ms) | Heap (B) | Stack (B) | E_total (mWh) | E_líq (mWh) |
|---|--:|--:|--:|--:|--:|--:|--:|--:|
| KeyGen | 10 | 131.44 | 131.62 | 131.70 | 128 | 5488 | 0.00480 | 0.00180 |
| Sign | 10 | 139.54 | 139.69 | 139.76 | 48 | 5488 | 0.00509 | 0.00191 |
| Verify | 10 | 151.41 | 151.43 | 151.43 | 48 | 5488 | 0.00553 | 0.00208 |

## WOLFSSL_LIB_ECDSA_P256_SHA256

_Potência média: **123.6 mW** (total) · **41.5 mW** (líquida)_


| Operação | N | Tempo méd (ms) | p95 (ms) | p99 (ms) | Heap (B) | Stack (B) | E_total (mWh) | E_líq (mWh) |
|---|--:|--:|--:|--:|--:|--:|--:|--:|
| KeyGen | 10 | 14.73 | 15.13 | 15.43 | 1328 | 5552 | 0.00051 | 0.00017 |
| Sign | 10 | 23.26 | 23.47 | 23.61 | 1900 | 5552 | 0.00080 | 0.00027 |
| Verify | 10 | 53.53 | 53.58 | 53.60 | 9980 | 5616 | 0.00184 | 0.00062 |

## WOLFSSL_LIB_EDDSA_25519

_Potência média: **124.2 mW** (total) · **42.1 mW** (líquida)_


| Operação | N | Tempo méd (ms) | p95 (ms) | p99 (ms) | Heap (B) | Stack (B) | E_total (mWh) | E_líq (mWh) |
|---|--:|--:|--:|--:|--:|--:|--:|--:|
| KeyGen | 10 | 18.92 | 18.98 | 18.99 | 448 | 6035 | 0.00065 | 0.00022 |
| Sign | 10 | 32.96 | 33.08 | 33.17 | 144 | 7269 | 0.00114 | 0.00039 |
| Verify | 10 | 41.25 | 41.29 | 41.30 | 2368 | 6896 | 0.00142 | 0.00048 |

## Sumário — energia total por operação (mWh)

| Algoritmo | KeyGen | Sign | Verify |
|---|--:|--:|--:|
| MBEDTLS_ECDSA_P256_SHA256 | 0.00077 | 0.00092 | 0.00134 |
| MBEDTLS_RSA_2048_SHA256 | 0.18113 | 0.01083 | 0.00133 |
| MICROECC_LIB_ECDSA_P256_SHA256 | 0.00480 | 0.00509 | 0.00553 |
| WOLFSSL_LIB_ECDSA_P256_SHA256 | 0.00051 | 0.00080 | 0.00184 |
| WOLFSSL_LIB_EDDSA_25519 | 0.00065 | 0.00114 | 0.00142 |
