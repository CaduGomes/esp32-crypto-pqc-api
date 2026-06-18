SHELL := /bin/bash

PORT_C6  ?= /dev/ttyACM0
PORT_INA ?= /dev/ttyACM1
IDF_DIR  ?= $(HOME)/esp/v5.5.1/esp-idf
PYTHON   ?= python3
PQC_N    ?= 10

_IDF = . $(IDF_DIR)/export.sh > /dev/null 2>&1

.PHONY: all bench fast-bench build flash fast-build fast-flash capture power monitor clean help \
        pqc-bench pqc-fast-bench pqc-build pqc-fast-build pqc-flash pqc-fast-flash pqc-report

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
## Executa TUDO de uma vez (N=10 por padrão, escopo curado): build → grava →
## captura conjunta (bench no C6 + potência no INA226) → relatório Markdown.
## Totalmente automático: bench_energia.py reseta o C6 sozinho (sem hard reset).
## N customizável: make pqc-report PQC_N=20  (ou PQC_N=30)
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
## N customizável: make pqc-bench PQC_N=20  (ou PQC_N=30)
pqc-bench: pqc-flash
	@echo ""
	@echo "================================================="
	@echo "  [PQC] Firmware gravado!"
	@echo ""
	@echo "  >>> Faça o HARD RESET no ESP32-C6 agora <<<"
	@echo "================================================="
	@echo ""
	@$(PYTHON) capture_c6.py $(PORT_C6)

## PQC rápido: só ML-DSA + Falcon, 2 iterações, 2 tamanhos de mensagem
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
	@PQC_BENCH=1 PQC_N=$(PQC_N) $(_IDF) && PQC_BENCH=1 PQC_N=$(PQC_N) idf.py reconfigure build

pqc-fast-build:
	@PQC_BENCH=1 FAST_BENCH=1 $(_IDF) && PQC_BENCH=1 FAST_BENCH=1 idf.py reconfigure build

pqc-flash: pqc-build
	@PQC_BENCH=1 PQC_N=$(PQC_N) $(_IDF) && PQC_BENCH=1 PQC_N=$(PQC_N) idf.py -p $(PORT_C6) flash

pqc-fast-flash: pqc-fast-build
	@PQC_BENCH=1 FAST_BENCH=1 $(_IDF) && PQC_BENCH=1 FAST_BENCH=1 idf.py -p $(PORT_C6) flash

## ────────────────────────────────────────────────────────────────────────────
## Apenas captura (firmware já gravado — pressione reset manualmente)
capture:
	@$(PYTHON) capture_c6.py $(PORT_C6)

## Captura de potência via INA226 (terminal separado)
power:
	@$(PYTHON) salva_logs.py $(PORT_INA)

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
	@echo "  pqc-report/pqc-bench/pqc-build/pqc-flash aceitam PQC_N (default 10):"
	@echo "  make pqc-report PQC_N=10   — padrão (~26 min de bancada)"
	@echo "  make pqc-report PQC_N=20   — ~51 min"
	@echo "  make pqc-report PQC_N=30   — ~1h16"
	@echo ""
	@echo "  ── Utilitários ──"
	@echo "  make capture      — capturar (C6 já gravado, press reset)"
	@echo "  make power        — capturar potência INA226 ($(PORT_INA))"
	@echo "  make monitor      — monitor serial"
	@echo "  make clean        — limpar build"
	@echo ""
	@echo "  Portas: PORT_C6=$(PORT_C6)  PORT_INA=$(PORT_INA)"
	@echo "  Ex: make pqc-bench PORT_C6=/dev/ttyACM1"
