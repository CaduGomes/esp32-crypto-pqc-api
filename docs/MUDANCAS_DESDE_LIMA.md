# Mudanças desde o último commit do Matheus Lima

Documento que consolida **tudo que foi feito neste repositório desde o último commit
herdado do baseline Matheus Lima**, que serviu de ponto de partida do TCC.

- **Commit-base (Lima):** `1de0aac` — *"Atualiza o README.md..."* — **29/mar/2026** (autor: Matheus).
- **HEAD documentado:** commit de 23/jun/2026 (autor: Cadu Gomes), build da campanha principal,
  registrado nos logs como `25d6801-dirty` (ver `docs/HISTORICO_GIT.md`).
- **Escala da mudança:** ~90 arquivos, +220 k linhas (grande parte são logs/CSVs de coleta).

> Para reprodução exata do ambiente e backend cripto, ver `REPRODUCIBILITY.md`.
> Para o roadmap original das melhorias, ver `PLANO_MELHORIAS.md`.

---

## 1. Linha do tempo (commits após o baseline Lima)

| Data | Resumo |
|------|--------|
| 05/abr/2026 | merge do fork do Matheus na main |
| 04 a 23/jun/2026 | bancada de benchmarks PQC de tempo, memória e energia (HEAD) |

A natureza do projeto mudou: o repositório do Lima era um framework de benchmark
**clássico** (RSA/ECDSA/EdDSA via mbedTLS/wolfSSL/micro-ecc). A partir daqui ele virou
um testbed de **criptografia pós-quântica (PQC)** com toda a tooling de coleta de
tempo, memória (heap/stack/flash) e **energia** (INA226).

---

## 2. O que foi adicionado de arquitetura / código

### 2.1 Backend PQC via liboqs (totalmente novo)

- **`components/liboqs/`** — `liboqs` portado como componente ESP-IDF (submódulo).
  - `oqsconfig.h` específico do ESP32: habilita só SPHINCS+, ML-DSA, FALCON e SLH-DSA;
    desabilita instruções AVX/SSE/NEON/AES-NI.
  - `CMakeLists.txt` filtra fontes com instruções de arquitetura incompatível (x86/ARM).
  - Patches: `OQS_MEM_aligned_alloc` forçado a alinhamento mínimo de 4 bytes; casts em
    `merkle.c` do SPHINCS+.
- **`components/CryptoAPI/include/LiboqsModule.h` + `src/LiboqsModule.cpp`** — 4º backend
  da fachada `CryptoAPI`, implementando a interface `ICryptoModule`
  (`init`/`gen_keys`/`sign`/`verify`/getters de tamanho de chave e assinatura).
- **RNG do HW:** `LiboqsModule` registra um gerador customizado via
  `OQS_randombytes_custom_algorithm`, substituindo o `/dev/urandom`. Dois modos:
  - `esp_fill_random` (HW), ativável com `LIBOQS_HW_RNG=1`;
  - **CTR_DRBG (mbedTLS) semeado** uma vez por execução (default), para reprodutibilidade
    — semente em `PQC_RNG_SEED` (default `20260623`), logada como `##RNG_SEED##`.

### 2.2 Fachada CryptoAPI estendida

- `enum Libraries` ganhou **`LIBOQS_LIB`** (`CryptoAPI.h`); a fachada agora tem 4 módulos.
- `enum Algorithms` (`CryptoApiCommons.h`) ganhou **toda a família PQC**: ML-DSA
  (44/65/87), Falcon (512/1024 + padded), SPHINCS+ SHA2/SHAKE (128/192/256, f e s) e
  SLH-DSA SHA2/SHAKE — além de aliases genéricos (`ML_DSA`, `FALCON`, etc.).
- `init_littlefs()` passou a retornar **`esp_err_t`** (antes `void`) e ganhou guarda de
  idempotência (`littlefs_initialized`) — evita remontar o LittleFS.

### 2.3 Entry points de benchmark

- **`main/bench_pqc.cpp` (novo)** — `app_main` do benchmark PQC, selecionado por
  `PQC_BENCH=1`. Mutuamente exclusivo com `main/main.cpp` (clássico).
- **`main/main.cpp`** — refatorado para o mesmo modelo de medição do PQC (stack painting,
  `esp_task_wdt`, linhas CSV no log). Serve hoje para re-medir o **baseline clássico no
  próprio testbed** (item P0-2 do `PLANO_MELHORIAS.md`).

---

## 3. Configurações que mudaram

| Arquivo | Mudança | Porquê |
|---------|---------|--------|
| `sdkconfig.defaults` | **arquivo novo** | PQC é pesado em RAM/CPU (ver abaixo) |
| `partitions.csv` | tabela custom; partição `littlefs` de 512 K; `factory` 1344 K | I/O de chaves/assinaturas em LittleFS |
| `main/CMakeLists.txt` | seleção de target por env var (`PQC_BENCH`, `FAST_BENCH`) | um único firmware por build |
| `components/CryptoAPI/CMakeLists.txt` | inclui `LiboqsModule`, link com liboqs | novo backend |
| `components/wolfssl/include/user_settings.h` | ajustes | compatibilidade |
| `experiments/test_strings_exact.h` | 6º tamanho passou a **1024 bytes** | corrige o provável typo `2024` do Lima (ver §5) |

**`sdkconfig.defaults` — valores críticos (não reduzir sem motivo):**

- `CONFIG_ESP_MAIN_TASK_STACK_SIZE=204800` (200 KB) — ML-DSA-87/sign aloca ~122 KB de
  locais na stack. **Resolveu o `Guru Meditation: Stack protection fault`** que ocorria com
  a stack default (~100 KB).
- `CONFIG_ESP_TASK_WDT_TIMEOUT_S=60` — SLH-DSA / SPHINCS+ 256-bit podem levar >60 s/sign.
- `CONFIG_MBEDTLS_SHA3_C=y` — Keccak/SHA3 exigido por ML-DSA/SPHINCS+.
- `CONFIG_HEAP_POISONING_COMPREHENSIVE=y` — captura overflow imediatamente.
- `CONFIG_PARTITION_TABLE_CUSTOM=y` + `partitions.csv`.

**Seleção de build por env var** (sem isso o firmware errado entra):

- `PQC_BENCH=1` → compila `bench_pqc.cpp`; sem ela → `main.cpp` (clássico).
- `FAST_BENCH=1` → smoke test (N reduzido), mesmos 6 algoritmos e 9 tamanhos.
- ⚠️ Trocar a env var exige `idf.py reconfigure` — os alvos do `Makefile` já fazem isso
  (ver bug §4).

---

## 4. Bugs corrigidos

| # | Bug | Impacto | Correção |
|---|-----|---------|----------|
| 1 | **Stack medido com `* 4`** | `uxTaskGetStackHighWaterMark()` no ESP-IDF já retorna **bytes** (`StackType_t` = 1 byte). O `(before-after)*4` **inflava 4×**: ML-DSA-44 Sign saía 208 KB, ML-DSA-87 491 KB (impossível, > stack de 200 KB). | Removido o `* 4` em `bench_pqc.cpp` e `main.cpp`. Valores corretos: ML-DSA-44 Sign **50,8 KB**, ML-DSA-87 **119,8 KB**, Falcon-512 42,4 KB, SPHINCS+-128f 2,5 KB. |
| 2 | **Stack high-water-mark cumulativo** | O HWM é o mínimo de stack livre desde o início da task — sem API de reset. Só a operação mais profunda registrava delta; o resto lia `before==after` → `StackUsed=0` em ~1139/1140 linhas. | **Stack painting:** repinta a região livre da stack com `0xA5` antes de cada operação (`pxTaskGetStackStart` + `__builtin_frame_address`), resetando o watermark → mede pico por operação. Auto-teste `##CALIB##` trava regressão de unidade. |
| 3 | **FAST_BENCH "grudado" no cache** | `idf.py build` não re-roda o *configure* ao trocar env var → uma "coleta full" saía com N=2. | Alvos do `Makefile` usam `idf.py reconfigure build`. |
| 4 | **`flash_footprint.py` media footprint igual p/ todos** | (a) `sig.c` usa `#ifdef OQS_ENABLE_SIG_x`, verdadeiro mesmo para `#define X 0` → esquema seguia habilitado; (b) CMakeLists compila por GLOB de família, fora do gate do oqsconfig. | A ferramenta passou a **comentar** o `#define` e os blocos `GLOB_RECURSE` das famílias indesejadas. Resultado: ML-DSA +102 KB, Falcon +152 KB, SPHINCS+ +63 KB de Flash. |
| 5 | **Build stale do `flash_footprint` (mtime)** | `restore` via `shutil.copy2` preservava mtime antigo → ninja não recompilava `sig.c` → run subsequente linkava contra ML-DSA desabilitado (`Time_us=0`). | `restore` agora usa `shutil.copy` + `os.utime(path, None)` (mtime=agora). |
| 6 | **`measureBaseline()` no `calibrate.ino`** | Somava só leituras com `isConversionReady()` mas dividia por 100 fixo → baseline subestimado ~3,5× (reportava 6,2 mA, real 22 mA). Afeta só a coluna `current_net`. | Acumula só leituras válidas e divide pela contagem real (`while(validSamples<100)`). Regravado no datalogger via `arduino-cli`. |

> **Importante:** qualquer dado de **stack** coletado **antes de 23/jun/2026** está inflado
> 4× e é inválido (bugs 1 e 2). Os dados de **heap** sempre foram confiáveis (heap usa
> janela com reset, `heap_caps_monitor_local_minimum_free_size_start/stop`).

**Gotchas operacionais registrados** (não são bugs de código, mas armadilhas da bancada):

- **Portas ACM trocam de papel:** `/dev/ttyACM0` e `ttyACM1` podem inverter C6↔datalogger
  entre replugs. Confirmar com `esptool --chip auto -p ... chip_id` antes de flashar
  (gravar firmware ESP-IDF no ESP32 clássico destruiria o datalogger).
- **INA dropout ~36 s:** o datalogger pode parar de transmitir cedo (hiccup do CDC/CH343);
  é transitório, re-rodar resolve. Conferir que a janela do `_ina.csv` cobre todo o `_marks.csv`.

---

## 5. Dados analisados — o que ficou igual, diferente e novo (vs Lima)

### Igual / comparável ao baseline Lima (preservado para comparação direta)

- **Método de energia `E = P × t` (mWh).** Confirmado empiricamente o achado do Lima: a
  potência média é **homogênea** entre algoritmos (~140–150 mW) — a energia é dominada pelo
  **tempo**. Não exige sincronização fina por operação.
- **Granularidade do relatório de energia:** mWh por KeyGen / Sign / Verify, Sign/Verify
  agregados sobre os 9 tamanhos (mesma estrutura do Cap. 5.1 do Lima).
- **9 tamanhos de mensagem:** 32, 64, 128, 256, 512, **1024**, 2048, 4096, 8192.

### Diferente do Lima

- **6º tamanho = 1024 bytes** (Lima registra `2024`, quase certo typo: os demais são
  potências de 2, e 2024 ≈ ano). Decisão: usar **1024** com nota de rodapé na tese.
- **Energia PQC > clássica é real, não erro de calibração:** RSA/ECDSA do Lima usam
  aceleradores de HW (MPI/ECC) do C6; PQC roda 100 % em software → mais corrente
  (~146 mW ativo vs ~110 mW clássico). O "40×" da literatura é inflado pela aceleração HW
  do clássico: re-medindo no mesmo testbed, ECDSA Sign HW vs ML-DSA-44 ≈ 36×, mas
  **micro-ecc (SW puro) vs ML-DSA-44 ≈ só 5,7×**.
- **N estratificado por variância** (substituiu o N=10 global do Lima para tornar p95/p99
  confiáveis — o IC do p99 era ~85 % com N=10):
  - **Determinísticas (CV<1%): N=30** — ML-DSA KeyGen/Verify; Falcon Sign/Verify;
    SPHINCS+ KeyGen/Sign/Verify.
  - **ML-DSA Sign (estocástica):** sweep N=100 por tamanho × 9 (`Type=Full`, regressão
    média×tamanho) **+** bloco de cauda N=1000 fixo em 256 B (`Type=TailFixed256`, p95/p99
    com IC estreito).
  - **Falcon KeyGen (estocástica):** N=1000 (gaussiana / rejeição).
  - CSV emitido em **streaming** (1 linha/iteração, sem arrays estáticos → não estoura .bss).

### Novo (não existia no Lima)

- **p95 / p99 + CV%** por (config, operação, tamanho) — relevante para o **rejection
  sampling** do ML-DSA (cauda longa). Resultado da coleta estratificada: IC95 do p99 do
  ML-DSA Sign caiu para 9–12 % (atende o critério ≤15 %); Falcon KeyGen ficou em 24–27 %
  (cauda extrema, exigiria N≥4000).
- **Footprint de Flash por família** de algoritmo (ferramenta `tools/flash_footprint.py`).
- **Stack pico por operação** válido (após correção dos bugs 1 e 2).
- **SPHINCS+ coletado pela 1ª vez** (nunca rodou com sucesso no baseline).
- **Autonomia de bateria** estimada (`autonomia.py`): duty-cycle 1 sign/min, bateria
  2000 mAh → Falcon-512 ~6,4 meses, ML-DSA-44 ~5,3, SPHINCS+ ~0,63.

---

## 6. Nova toolchain de coleta e análise (Python) e o `Makefile`

Todos novos desde o Lima:

| Script | Função |
|--------|--------|
| `capture_c6.py` | lê o serial do C6, grava `resultados_c6/c6_*.{log,csv}` |
| `bench_energia.py` | captura conjunta das 2 portas (C6 + INA226), carimba com wall-clock do host; reseta o C6 por software (DTR/RTS); mede idle pós-bench |
| `analyze_energia.py` | E = P_média_config × t_operação; energia total (comparável ao Lima) e líquida (desconta idle) |
| `analyze_pqc_stats.py` | stats de tempo/memória por (config, operação): média, desvio, p95/p99, CV% |
| `gerar_relatorio.py` | relatório Markdown único (tempo méd/p95/p99 + memória + energia) |
| `plot_corrente.py` | figuras de perfil de corrente |
| `autonomia.py` | estimativa de autonomia de bateria |
| `salva_logs.py` | captura manual de potência do INA226 (interativo) |
| `tools/flash_footprint.py` | footprint de Flash incremental por família PQC |
| `calibrate.ino` | firmware Arduino do datalogger INA226 (não é ESP-IDF) |

**`Makefile` (novo):** wrapper sobre `idf.py` que faz o source do ESP-IDF e seta as env
vars. Alvos principais: `make pqc-report` (★ tudo automático), `pqc-bench`, `pqc-fast-bench`,
`bench` (clássico), `flash-footprint`, `report`, `capture`, `power`, `monitor`.

**Schema CSV** padronizado: `Config,Operation,StringSize,Type,Iteration,Time_us,HeapUsed,StackUsed`.

---

## 7. Escopo curado (6 algoritmos)

O `pqc_configs[]` (em `bench_pqc.cpp`) foi **curado** dos 31 configs possíveis para 6:

- **Núcleo Nível 1:** ML-DSA-44, Falcon-512, SPHINCS+-SHA2-128F.
- **Exploratório Níveis 3/5:** ML-DSA-65, ML-DSA-87, Falcon-1024.

Os demais (padded, 192/256, variante `s`, SLH-DSA) saíram por **tempo proibitivo** (`sign`
de minutos) — permanecem no histórico do git.

---

## 8. Estado da coleta (jun/2026)

Todos os itens da bancada foram fechados com dados válidos (T1 stack, T2 footprint,
T4 tempo+cauda, T6 baseline clássico no testbed, T7 energia, T8 validação round-trip,
T10 autonomia). A coleta estratificada final é a `energia_20260624_085939` (~9h27 de run,
seed `20260623`, `##CALIB##` OK, round-trip 9/9 e rejeição 9/9 nos 6 algoritmos).

Pendência remanescente: redação na tese e geração das tabelas/figuras LaTeX (o script de
análise final `analise_estatistica.py` vive no repo da dissertação, não neste).
