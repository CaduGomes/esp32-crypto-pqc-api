# ESP32 Crypto API

Cryptographic benchmark framework for ESP32 devices, focused on digital signatures, execution time, and memory footprint (heap + stack). This project is based on the original repository: https://github.com/bristotgl/esp32-crypto-api.

## Overview

The project provides a unified API (`CryptoAPI`) to execute the same benchmark flow across multiple crypto libraries and algorithms. The current benchmark pipeline in `main/main.cpp` runs in three phases:

1. Memory profiling per configuration.
2. Silent performance measurements (keygen/sign/verify).
3. Aggregated report printing, including CSV lines in log output.

## Supported Libraries and Algorithms

### Libraries

- `mbedTLS`
- `wolfSSL`
- `micro-ecc`

### Algorithms currently configured in `main/main.cpp`

- `RSA` (mbedTLS and wolfSSL)
   - 2048 bits
   - 4096 bits (mbedTLS)
- `ECDSA`
   - `secp256r1` (P-256)
   - `secp521r1` (P-521)
   - `brainpoolP256r1`
   - `brainpoolP512r1`
- `EdDSA` (wolfSSL)
   - `Ed25519`
   - `Ed448`

### Hashes currently configured in benchmarks

- `SHA-256`
- `SHA-512`

## Main Features

- Unified benchmark API for different crypto backends.
- Detailed memory profiling using local heap monitoring and stack high-water mark.
- Performance measurements for key generation, signature, and verification.
- CSV output in logs for downstream analysis.
- Python helper scripts for post-processing.

## Requirements

### Hardware

- ESP32 board (the current benchmark header references ESP32-C6).
- USB cable for flashing/monitoring.

### Software

- ESP-IDF `5.3.1+` (recommended).
- Python environment provided by ESP-IDF tools.
- VS Code + ESP-IDF extension (recommended workflow).

## Setup

### 0. Clone with the liboqs submodule

```bash
git clone --recursive https://github.com/CaduGomes/esp32-crypto-pqc-api.git
# or, in an existing clone:
git submodule update --init --recursive
```

### 1. Install ESP-IDF

Follow the official documentation:
https://docs.espressif.com/projects/esp-idf/en/latest/esp32/get-started/index.html

Use an ESP-IDF shell (`ESP-IDF PowerShell`, `ESP-IDF CMD`, or equivalent terminal with `idf.py` available).

### 2. Configure wolfSSL source location

After this, the project should be up and running on your device.

## Integração liboqs e Alterações para PQC

Para suportar algoritmos Post-Quantum Cryptography (PQC) utilizando a biblioteca `liboqs` no ESP32, foram realizadas diversas modificações e configurações específicas.

### Alterações de Configuração (sdkconfig.defaults)

Para garantir a execução correta dos algoritmos PQC, que são intensivos em memória e processamento, as seguintes configurações foram aplicadas:

*   **Task Watchdog:** O timeout foi aumentado para **60 segundos** (`CONFIG_ESP_TASK_WDT_TIMEOUT_S=60`) para evitar resets durante a execução do algoritmo SLH-DSA, que pode levar cerca de 20 segundos para assinar.
*   **Stack Size:** O tamanho da pilha da tarefa principal foi aumentado para **100KB** (`CONFIG_ESP_MAIN_TASK_STACK_SIZE=102400`) para suportar o consumo elevado de memória do algoritmo ML-DSA (Dilithium).
*   **System Event Stack:** Aumentado para 4KB (`CONFIG_ESP_SYSTEM_EVENT_TASK_STACK_SIZE=4096`) como precaução.
*   **Heap Debugging:** Habilitado `CONFIG_HEAP_POISONING_COMPREHENSIVE=y` para detecção precoce de corrupção de memória.
*   **SHA3:** Habilitado suporte a SHA3 no MbedTLS (`CONFIG_MBEDTLS_SHA3_C=y`).
*   **Partition Table:** Configurado para usar uma tabela de partições personalizada (`CONFIG_PARTITION_TABLE_CUSTOM=y`, `partitions.csv`) para incluir uma partição `littlefs` necessária para o sistema de arquivos.

### Alterações na Biblioteca liboqs (Porting para ESP32)

A biblioteca `liboqs` foi integrada como um componente ESP-IDF em `components/liboqs`, com as seguintes adaptações:

1.  **Configuração (oqsconfig.h):**
    *   Criado arquivo de configuração específico para ESP32.
    *   Habilitados apenas os algoritmos necessários: **SPHINCS+**, **ML-DSA** (Dilithium), **FALCON** e **SLH-DSA**.
    *   Desabilitadas instruções específicas de arquitetura não suportadas pelo ESP32 (AVX, SSE, NEON, AES-NI, etc.).

2.  **Build System (CMakeLists.txt):**
    *   Implementado filtro para excluir arquivos fonte que utilizam instruções de arquitetura incompatíveis (x86, ARM, AVX, SSE).
    *   Configurada a cópia automática de headers necessários e inclusão de diretórios específicos do PQClean.

3.  **Correções de Código (Patches):**
    *   **`src/common/common.c`**:
        *   A função `OQS_MEM_aligned_alloc` foi ajustada para garantir um alinhamento mínimo de 4 bytes, evitando erros de acesso à memória no ESP32.
        *   Correção de erros de sintaxe (diretivas de pré-processador).
    *   **`src/sig/sphincs/.../merkle.c`**: Adicionados *type casts* explícitos `(uint32_t *)` para corrigir avisos de tipos de ponteiro incompatíveis.

4.  **Integração com Hardware (RNG):**
    *   **`components/CryptoAPI/src/LiboqsModule.cpp`**: Implementada a função `oqs_esp32_randombytes` que utiliza o gerador de números aleatórios de hardware do ESP32 (`esp_fill_random`). Esta função foi registrada no `liboqs` via `OQS_randombytes_custom_algorithm` para substituir a leitura padrão de `/dev/urandom`.

### Outras Adições

*   **`partitions.csv`**: Arquivo de tabela de partições criado para definir o layout da flash, incluindo a partição `littlefs`.
This repository includes a local wolfSSL ESP-IDF component under `components/wolfssl`, but it still expects the wolfSSL source tree path via `WOLFSSL_ROOT`.

1. Download/extract wolfSSL source code.
2. Set environment variable `WOLFSSL_ROOT` to the wolfSSL root folder.

Windows (PowerShell, current session):

```powershell
$env:WOLFSSL_ROOT = "C:\path\to\wolfssl"
```

Linux/macOS (bash/zsh, current session):

```bash
export WOLFSSL_ROOT="/path/to/wolfssl"
```

If needed, persist the environment variable in your system/user profile.

### 3. Clone project

```bash
git clone <repository-url>
cd esp32-crypto-api
```

## Build and Run

### CLI flow

1. Set target (first build or when changing board):

```bash
idf.py set-target esp32c6
```

2. Build:

```bash
idf.py build
```

3. Flash and monitor:

```bash
idf.py flash monitor
```

To exit monitor, press `Ctrl+]`.

### Clean and rebuild

```bash
idf.py fullclean
idf.py build
```

If you prefer deleting the `build` directory manually:

Windows PowerShell:

```powershell
Remove-Item -Recurse -Force .\build
```

Linux/macOS:

```bash
rm -rf build
```

### VS Code tasks available in this workspace

- `Build - Build project`
- `Set ESP-IDF Target`
- `Clean - Clean the project`
- `Flash - Flash the device`
- `Monitor: Start the monitor`

## Benchmark Configuration

### Enable/disable test sets

Edit `test_configs[]` in `main/main.cpp`.

Each entry defines:

- library (`Libraries` enum)
- algorithm (`Algorithms` enum)
- hash (`Hashes` enum)
- RSA key size (or `0` for non-RSA)
- display name for logs

### Iteration counts

In `main/main.cpp`:

```cpp
#define NUM_KEY_GENERATIONS 10
#define NUM_SIGN_TESTS 10
#define NUM_VERIFY_TESTS 10
```

## Output and Metrics

The benchmark logs include:

- Memory footprint summary per configuration:
   - persistent heap delta
   - peak stack usage
   - total footprint
- Timing statistics for key generation:
   - average, minimum, maximum, standard deviation
- Per-message-size sign/verify timings.
- CSV records with schema:

```text
Config,Operation,StringSize,Type,Iteration,Time_us,HeapUsed,StackUsed
```

## Result Analysis Scripts

- `analyze_memory.py`
- `analyze_memory_visual.py`

These scripts can be used to process benchmark output files and generate summaries/visualizations.

## Data and analysis for the JISA paper

The raw measurements and the analysis scripts behind the paper "Measured Time, Energy and Memory Cost of
Post-Quantum Digital Signatures on a RISC-V IoT SoC..." are in this repository. The scripts, their generated outputs
(tables, CSVs, LaTeX snippets, figures), the per-message-size results and the full description of the energy method are in
[`analysis/`](analysis/README.md). Every script runs from the repository root, for example:

```bash
uv run --with pandas --with numpy --with scipy --with matplotlib --with tabulate python analysis/b3_b6_reanalise.py
```

Runs that back the paper (raw files in `resultados_energia/`, one set of `_c6.csv`, `_c6.log`, `_ina.csv`, `_marks.csv` per campaign):

| campaign ID | content | used for |
|---|---|---|
| `energia_20260624_085939` | main PQC campaign (ML-DSA-44/65/87, Falcon-512/1024, SPHINCS+-128f), 9 message sizes, INA226 series | time, energy, memory, classical and lifetime tables, figures, per-size results |
| `energia_20260623_124610` | classical baseline (RSA-2048, ECDSA P-256 with three libraries, Ed25519) | classical comparison, classical energy |
| `energia_20260907_162949valido` | exploratory run (SLH-DSA, SPHINCS+-128s, MAYO, SNOVA, LMS, XMSS), valid part | SLH-DSA result (table row and comparison with SPHINCS+), stability and hash-slope checks |
| `energia_20260912_151758` | exploratory phase 1 (SPHINCS+-128f/128s, SLH-DSA-128f, MAYO-1/2) | repeats the SLH-DSA measurement of 07/09 (nearly identical values); stability cross-check, no paper number |
| `energia_20260912_174847` | exploratory phase 2 (SNOVA, LMS, XMSS) | LMS/XMSS result |
| `energia_20260913_110109` | exploratory phase 3 (UOV) | hash-slope check |

Additional runs read only by the stability and inventory checks: `energia_20260614_173534`, `energia_20260614_180035`,
`energia_20260614_183203`, `energia_20260614_185421`, `energia_20260623_165323` (all in `resultados_energia/`),
`resultados_c6/c6_20260604_*`, `c6_20260614_162921`, `c6_20260623_133357`, and the Flash footprint in
`resultados_footprint/footprint_20260623_130547.*`. The inventory of every campaign (date, configurations, N, build, voltage,
idle power, use in the paper) is in `analysis/out/inventario_resumo.md` and in the inventory section of `analysis/README.md`.

Note: the paper's tables use the 256-byte values computed by the scripts in `analysis/`, not the pipeline summaries. For the
main PQC campaign, `energia_20260624_085939_resultado.csv` and `_relatorio.md` come from the current `analyze_energia.py` and
`gerar_relatorio.py`; `energia_20260624_085939_resultado_tese.csv` and `_relatorio_tese.md` are the earlier (thesis) versions,
with the mean time pooled over all rows. See `analysis/README.md` for the difference.

## Project Structure

```text
esp32-crypto-api/
|- components/
|  |- CryptoAPI/
|  |  |- include/
|  |  |- src/
|  |- micro-ecc/
|  |- wolfssl/
|- experiments/
|  |- test_strings_exact.h
|- main/
|  |- main.cpp
|- CMakeLists.txt
|- partitions.csv
|- sdkconfig
|- README.md
```

## Troubleshooting

### Build fails with wolfSSL errors

- Validate `WOLFSSL_ROOT` path.
- Confirm ESP-IDF environment is loaded in the current shell.
- Ensure there is no component conflict between:
   - `components/wolfssl`
   - `managed_components/wolfssl__wolfssl`

### Flash or monitor issues

- Check USB cable and serial port.
- Verify selected port/target in ESP-IDF extension.
- Retry with board in bootloader mode when needed.

### Memory pressure during benchmarks

- Reduce `NUM_KEY_GENERATIONS`, `NUM_SIGN_TESTS`, and `NUM_VERIFY_TESTS`.
- Temporarily reduce enabled entries in `test_configs[]`.

## Credits

- Current work: Matheus Francisco Rodrigues Lima
- Based on: https://github.com/bristotgl/esp32-crypto-api
