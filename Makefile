SHELL := /bin/bash

PORT_C6  ?= /dev/ttyACM0
PORT_INA ?= /dev/ttyACM1
IDF_DIR  ?= $(HOME)/esp/v5.5.1/esp-idf
PYTHON   ?= python3

_IDF = . $(IDF_DIR)/export.sh > /dev/null 2>&1

# Overrides opcionais (só entram no env se você passar na linha de make):
#   N estratificado do bench PQC (ver bench_pqc.cpp / main/CMakeLists.txt):
#     N_DETERMINISTIC (30) N_SIGN_SWEEP (100) N_SIGN_TAIL (1000) N_KEYGEN_STOCH (1000)
#   RNG da liboqs (ver components/CryptoAPI): PQC_RNG_SEED (20260623) LIBOQS_HW_RNG
# Ex.: make pqc-report N_KEYGEN_STOCH=300        # Falcon KeyGen mais curto (~37min)
#      make pqc-report N_SIGN_TAIL=1000 PQC_RNG_SEED=42
export PQC_EXPLORE_PART N_DETERMINISTIC N_SIGN_SWEEP N_SIGN_TAIL N_KEYGEN_STOCH N_SLOW_SIGN N_STATEFUL_KEYGEN PQC_RNG_SEED LIBOQS_HW_RNG

.PHONY: all bench fast-bench build flash fast-build fast-flash capture power monitor clean help \
        pqc-bench pqc-fast-bench pqc-build pqc-fast-build pqc-flash pqc-fast-flash pqc-report comparativo

## Alvo padrão: compila, grava e captura resultados
all: bench

bench: flash
	@echo ""
	@echo "================================================="
	@echo "  Firmware gravado!"
	@echo ""
	@echo "  >>> Faça o HARD RESET no ESP32-C6 agora <<<"
	@echo "================================================="
	@echo ""
	@$(PYTHON) capture_c6.py $(PORT_C6)

## Benchmark rápido para teste: 4 configs, 2 iterações, 3 tamanhos de mensagem
fast-bench: fast-flash
	@echo ""
	@echo "================================================="
	@echo "  [FAST] Firmware gravado!"
	@echo ""
	@echo "  >>> Faça o HARD RESET no ESP32-C6 agora <<<"
	@echo "================================================="
	@echo ""
	@$(PYTHON) capture_c6.py $(PORT_C6)

# 'reconfigure' força o CMake a reavaliar as env vars PQC_BENCH/FAST_BENCH —
# sem isso, alternar entre modos não pega (a definição fica grudada no cache).
build:
	@$(_IDF) && idf.py reconfigure build

fast-build:
	@FAST_BENCH=1 $(_IDF) && FAST_BENCH=1 idf.py reconfigure build

flash: build
	@$(_IDF) && idf.py -p $(PORT_C6) flash

fast-flash: fast-build
	@FAST_BENCH=1 $(_IDF) && FAST_BENCH=1 idf.py -p $(PORT_C6) flash

## ─── PQC completo + energia + relatório final único ────────────────────────
## Executa TUDO de uma vez (N ESTRATIFICADO por classe de variância — ver
## bench_pqc.cpp): build → grava → captura conjunta (bench no C6 + potência no
## INA226) → relatório Markdown. Automático: bench_energia.py reseta o C6 sozinho.
## ATENÇÃO: com os defaults (Falcon KeyGen N=1000, ML-DSA Sign cauda N=1000) a
## bancada leva HORAS. Para encurtar: make pqc-report N_KEYGEN_STOCH=300
pqc-report: pqc-flash
	@echo ""
	@echo "================================================="
	@echo "  [PQC REPORT] Firmware gravado. Captura conjunta"
	@echo "  (bench + INA226) — reset automático, aguarde."
	@echo "================================================="
	@echo ""
	@$(PYTHON) bench_energia.py $(PORT_C6) $(PORT_INA)
	@$(PYTHON) gerar_relatorio.py
	@echo ""
	@echo "  >>> Relatório final: resultados_energia/energia_<ts>_relatorio.md"

## ─── Benchmark PQC (apenas pós-quânticos) ──────────────────────────────────
## Escopo curado: 6 algoritmos (ML-DSA-44/65/87, Falcon-512/1024, SPHINCS+-128F)
## N estratificado por (esquema, operação) — overrides: N_DETERMINISTIC etc.
pqc-bench: pqc-flash
	@echo ""
	@echo "================================================="
	@echo "  [PQC] Firmware gravado!"
	@echo ""
	@echo "  >>> Faça o HARD RESET no ESP32-C6 agora <<<"
	@echo "================================================="
	@echo ""
	@$(PYTHON) capture_c6.py $(PORT_C6)

## PQC smoke test: mesmos 6 algoritmos e 9 tamanhos, N mínimo (2/2/4/4)
pqc-fast-bench: pqc-fast-flash
	@echo ""
	@echo "================================================="
	@echo "  [PQC FAST] Firmware gravado!"
	@echo ""
	@echo "  >>> Faça o HARD RESET no ESP32-C6 agora <<<"
	@echo "================================================="
	@echo ""
	@$(PYTHON) capture_c6.py $(PORT_C6)

pqc-build:
	@PQC_BENCH=1 $(_IDF) && PQC_BENCH=1 idf.py reconfigure build

# ── Modo exploratório (fora do escopo da tese) ──────────────────────────────
# Multivariadas da 3ª rodada (MAYO/SNOVA/UOV) + eixos de comparação do SPHINCS+.
# 'reconfigure' é obrigatório ao alternar de/para este modo (ver gotcha do cache).
# Build separado (build_explore/ + sdkconfig.explore) para não mexer nas
# condições de memória do firmware da tese — ver sdkconfig.explore.
# Efeito colateral bom: some o gotcha de alternar FAST_BENCH no mesmo cache.
_EXPLORE_ENV = PQC_BENCH=1 PQC_EXPLORE=1
_EXPLORE_ARGS = -B build_explore -DSDKCONFIG=build_explore/sdkconfig -DSDKCONFIG_DEFAULTS="sdkconfig.defaults;sdkconfig.explore"

pqc-explore-build:
	@$(_EXPLORE_ENV) $(_IDF) && $(_EXPLORE_ENV) idf.py $(_EXPLORE_ARGS) reconfigure build

pqc-explore-flash: pqc-explore-build
	@$(_EXPLORE_ENV) $(_IDF) && $(_EXPLORE_ENV) idf.py $(_EXPLORE_ARGS) -p $(PORT_C6) flash

# ── Explore quebrado em duas execuções (limita perda por brownout) ──────────
# p1 (~2,4 h): SPHINCS+ x3 + MAYO x2   |   p2 (~3,0 h): SNOVA x2 + LMS + XMSS
# Cada parte gera seu próprio run em resultados_energia/. Ver a nota sobre o
# CTR_DRBG em bench_pqc.cpp antes de comparar com runs não-quebrados.
pqc-explore-p1:
	@$(_EXPLORE_ENV) PQC_EXPLORE_PART=1 $(_IDF) && $(_EXPLORE_ENV) PQC_EXPLORE_PART=1 \
	  idf.py $(_EXPLORE_ARGS) -p $(PORT_C6) reconfigure build flash
	@python3 bench_energia.py $(PORT_C6) $(PORT_INA)

pqc-explore-p2:
	@$(_EXPLORE_ENV) PQC_EXPLORE_PART=2 $(_IDF) && $(_EXPLORE_ENV) PQC_EXPLORE_PART=2 \
	  idf.py $(_EXPLORE_ARGS) -p $(PORT_C6) reconfigure build flash
	@python3 bench_energia.py $(PORT_C6) $(PORT_INA)

pqc-explore: pqc-explore-flash
	@echo "== captura conjunta (bench + INA226), reset por software =="
	@python3 bench_energia.py $(PORT_C6) $(PORT_INA)
	@python3 gerar_relatorio.py

# ── Perfil UOV isolado ──────────────────────────────────────────────────────
_UOV_ENV = PQC_BENCH=1 PQC_EXPLORE=1 PQC_EXPLORE_UOV=1
_UOV_ARGS = -B build_uov -DSDKCONFIG=build_uov/sdkconfig -DSDKCONFIG_DEFAULTS="sdkconfig.defaults;sdkconfig.explore-uov"

pqc-explore-uov:
	@$(_UOV_ENV) $(_IDF) && $(_UOV_ENV) idf.py $(_UOV_ARGS) -p $(PORT_C6) reconfigure build flash
	@python3 bench_energia.py $(PORT_C6) $(PORT_INA)

pqc-explore-uov-fast:
	@$(_UOV_ENV) FAST_BENCH=1 $(_IDF) && $(_UOV_ENV) FAST_BENCH=1 idf.py $(_UOV_ARGS) -p $(PORT_C6) reconfigure build flash
	@python3 bench_energia.py $(PORT_C6) $(PORT_INA)

pqc-explore-fast:
	@$(_EXPLORE_ENV) FAST_BENCH=1 $(_IDF) && $(_EXPLORE_ENV) FAST_BENCH=1 idf.py $(_EXPLORE_ARGS) -p $(PORT_C6) reconfigure build flash
	@python3 bench_energia.py $(PORT_C6) $(PORT_INA)

pqc-fast-build:
	@PQC_BENCH=1 FAST_BENCH=1 $(_IDF) && PQC_BENCH=1 FAST_BENCH=1 idf.py reconfigure build

pqc-flash: pqc-build
	@PQC_BENCH=1 $(_IDF) && PQC_BENCH=1 idf.py -p $(PORT_C6) flash

pqc-fast-flash: pqc-fast-build
	@PQC_BENCH=1 FAST_BENCH=1 $(_IDF) && PQC_BENCH=1 FAST_BENCH=1 idf.py -p $(PORT_C6) flash

## NOTA: a coleta de cauda do ML-DSA agora faz parte do desenho estratificado
## padrão (plan_for() em bench_pqc.cpp emite o bloco Type=TailFixed256 em 256 B).
## Não há mais alvo/modo FOCUS dedicado — um único build cobre todo o desenho.

## ─── Baseline CLÁSSICO com energia, mesma bancada da PQC (T6) ───────────────
## Flasha o firmware clássico (ECDSA P-256 HW + micro-ecc SW puro + Ed25519 +
## RSA-2048) e roda a captura conjunta + relatório, idêntico ao pqc-report.
## Reset automático (DTR/RTS) — sem hard reset manual.
report: flash
	@echo ""
	@echo "================================================="
	@echo "  [REPORT CLÁSSICO] Firmware gravado. Captura"
	@echo "  conjunta (bench + INA226) — reset automático."
	@echo "================================================="
	@echo ""
	@$(PYTHON) bench_energia.py $(PORT_C6) $(PORT_INA)
	@$(PYTHON) gerar_relatorio.py
	@echo ""
	@echo "  >>> Relatório final: resultados_energia/energia_<ts>_relatorio.md"

## ─── Footprint de Flash por esquema (T2) — só build, sem hardware ───────────
## Compila baseline + 1 build por esquema isolado e tabula o Flash incremental.
## Lento (vários builds). Use --dry-run antes para conferir o plano.
flash-footprint:
	@$(PYTHON) tools/flash_footprint.py --idf-dir $(IDF_DIR)

## ────────────────────────────────────────────────────────────────────────────
## Apenas captura (firmware já gravado — pressione reset manualmente)
capture:
	@$(PYTHON) capture_c6.py $(PORT_C6)

## Captura de potência via INA226 (terminal separado)
power:
	@$(PYTHON) salva_logs.py $(PORT_INA)

## Página HTML comparativa de todas as assinaturas (capturas definitivas, sem hardware)
comparativo:
	@$(PYTHON) gerar_comparativo.py

## Monitor serial (debug — sair com Ctrl+])
monitor:
	@$(_IDF) && idf.py -p $(PORT_C6) monitor

clean:
	@$(_IDF) && idf.py fullclean

help:
	@echo "Targets disponíveis:"
	@echo ""
	@echo "  ── Benchmark clássico (RSA, ECDSA, EdDSA) ──"
	@echo "  make              — build + flash + captura (padrão)"
	@echo "  make bench        — idem"
	@echo "  make fast-bench   — rápido: 4 configs, 2 iters, 3 tamanhos"
	@echo "  make build        — apenas compilar"
	@echo "  make fast-build   — apenas compilar (rápido)"
	@echo "  make flash        — compilar + gravar"
	@echo "  make fast-flash   — compilar + gravar (rápido)"
	@echo ""
	@echo "  ── Benchmark PQC (escopo: ML-DSA-44/65/87, Falcon-512/1024, SPHINCS+-128F) ──"
	@echo "  make pqc-report     — TUDO: build + grava + energia + relatório único ★"
	@echo "  make pqc-bench      — build + flash + captura (só C6, hard reset)"
	@echo "  make pqc-fast-bench — smoke test: N=2, mesmos algoritmos/tamanhos"
	@echo "  make pqc-build      — apenas compilar firmware PQC"
	@echo "  make pqc-fast-build — apenas compilar firmware PQC (rápido)"
	@echo "  make pqc-flash      — compilar + gravar firmware PQC"
	@echo "  make pqc-fast-flash — compilar + gravar firmware PQC (rápido)"
	@echo ""
	@echo "  N estratificado (um build cobre tudo) — overrides por env:"
	@echo "    N_DETERMINISTIC=30  N_SIGN_SWEEP=100  N_SIGN_TAIL=1000  N_KEYGEN_STOCH=1000"
	@echo "  make pqc-report                      — defaults (HORAS: Falcon KeyGen N=1000)"
	@echo "  make pqc-report N_KEYGEN_STOCH=300   — Falcon KeyGen mais curto (~37min)"
	@echo "  RNG: PQC_RNG_SEED=<int> (default 20260623)  LIBOQS_HW_RNG=1 (RNG de HW)"
	@echo ""
	@echo "  ── Utilitários ──"
	@echo "  make capture      — capturar (C6 já gravado, press reset)"
	@echo "  make power        — capturar potência INA226 ($(PORT_INA))"
	@echo "  make monitor      — monitor serial"
	@echo "  make comparativo  — página HTML com todas as assinaturas (docs/)"
	@echo "  make clean        — limpar build"
	@echo ""
	@echo "  Portas: PORT_C6=$(PORT_C6)  PORT_INA=$(PORT_INA)"
	@echo "  Ex: make pqc-bench PORT_C6=/dev/ttyACM1"
