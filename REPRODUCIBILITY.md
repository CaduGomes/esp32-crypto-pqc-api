# Ambiente de reprodução e backend criptográfico

> Fecha **T9** (fixar o ambiente exato) e **T3** (qual backend de *hash* a liboqs
> usa nesta build) do plano de testes interno do TCC (`tcc/arquivo/melhorias_testes_proxima_execucao.md`, não publicado). Todos os valores aqui
> foram **verificados** no repositório/submódulo, não estimados.
> Atualizado em 2026-06-22.

## 1. Versões fixas (T9)

| Componente | Versão / identificador | Como verificar |
|---|---|---|
| **liboqs** | `0.15.0` — commit **`97f6b86b1b6d109cfd43cf276ae39c2e776aed80`** | `git -C components/liboqs rev-parse HEAD` / `git -C components/liboqs describe --tags` |
| **ESP-IDF** | `v5.5.1` (`~/esp/v5.5.1/esp-idf`) | `IDF_DIR` no `Makefile`; `idf.py --version` |
| **Toolchain** | RISC-V `riscv32-esp-elf-gcc` (do ESP-IDF v5.5.1) | `riscv32-esp-elf-gcc --version` dentro do shell IDF |
| **SoC** | ESP32-C6 (RISC-V), CPU **160 MHz**, XTAL 40 MHz | `CONFIG_ESP_DEFAULT_CPU_FREQ_MHZ=160`, `CONFIG_XTAL_FREQ=40` |
| **Repositório** | `https://github.com/CaduGomes/esp32-crypto-pqc-api.git` | `git remote -v` |

> ⚠️ **Correção para a tese:** o manuscrito registra "liboqs 0.12.0-dev". O submódulo
> efetivamente compilado é **0.15.0** (commit `97f6b86`). Atualizar a citação no Cap. 3.

### Flag de otimização do compilador — atenção

O `sdkconfig` está com **`CONFIG_COMPILER_OPTIMIZATION_DEBUG=y`**, que mapeia para
**`-Og`** (otimização de depuração), **não** `-O2`/`-Os`. Todas as medições de tempo/energia
foram coletadas sob `-Og`. Isso precisa constar na reprodutibilidade do Cap. 3 (a hipótese
de `-O2`/`-Os` no plano original está incorreta para esta build).

- Para reproduzir os números atuais: manter `-Og` (padrão do `sdkconfig`).
- Se for desejado um cenário "otimizado", trocar para `CONFIG_COMPILER_OPTIMIZATION_SIZE`
  (`-Os`) ou `..._PERF` (`-O2`) e **re-coletar** — os tempos cairão e os números antigos
  deixam de valer.

### Opções de build relevantes (de `sdkconfig.defaults` / `sdkconfig`)

- `CONFIG_ESP_MAIN_TASK_STACK_SIZE=204800` (200 KB) — ML-DSA-87/sign aloca ~122 KB na pilha.
- `CONFIG_ESP_TASK_WDT_TIMEOUT_S=60` (e `esp_task_wdt_deinit()` no bench).
- `CONFIG_MBEDTLS_SHA3_C=y`, `CONFIG_HEAP_POISONING_COMPREHENSIVE=y`.
- Partição custom (`partitions.csv`) com `littlefs` (512 K) para I/O de chaves.

## 2. Backend de *hash* da liboqs nesta build (T3)

**Pergunta:** o acelerador de SHA por hardware do ESP32-C6 é usado pela liboqs nesta build?

**Resposta factual: NÃO.** A liboqs usa a **implementação C portável** de SHA-2 e SHA-3/SHAKE.
O periférico SHA do C6 só é exercido pelo mbedtls do ESP-IDF — que a liboqs **não** chama.

Evidências (todas verificáveis):

1. **SHA-2** — em `components/liboqs/src/common/CMakeLists.txt`, com `OQS_USE_SHA2_OPENSSL`
   desligado (não há OpenSSL no alvo ESP32), seleciona-se `SHA2_IMPL = sha2/sha2_impl.c +
   sha2/sha2_c.c` (C portável). A variante acelerada por hardware ARM (`sha2_armv8.c`) é
   ignorada no RISC-V.
2. **SHA-3 / SHAKE** — sem OpenSSL e sem AVX, usa-se **XKCP** em C:
   `SHA3_IMPL = sha3/xkcp_sha3.c + sha3/xkcp_sha3x4.c` (Keccak portável).
3. **Sem registro de callback** — a liboqs permite substituir a implementação de SHA via
   `OQS_SHA2_set_callbacks` / `OQS_SHA3_set_callbacks`. Uma busca em `components/CryptoAPI/`
   e `main/` confirma que **nenhum** desses é chamado: o default
   (`sha2_default_callbacks` → C) permanece ativo.
4. **O hardware existe, mas só o mbedtls o usa** — `CONFIG_SOC_SHA_SUPPORT_SHA256=y` e
   `CONFIG_MBEDTLS_HARDWARE_SHA=y` confirmam o periférico SHA e seu uso pelo mbedtls do IDF,
   que é um caminho **separado** da liboqs.

### Consequência para a reconciliação com Nielsen (Cap. 4)

A hipótese registrada no manuscrito — "SPHINCS+-SHA2 é mais rápido aqui porque a liboqs usa
o acelerador de SHA do C6" — é **refutada por esta build**: a liboqs faz SHA-256 em software.
Logo a inversão (ML-DSA mais lento, SPHINCS+ mais rápido que Nielsen) **não** se explica por
aceleração de *hash*. Trocar a frase do Cap. 4 por uma afirmação factual:

> "Nesta build, a liboqs computa SHA-2 e SHA-3/SHAKE em software (C portável / XKCP); o
> acelerador de SHA do ESP32-C6 não é exercido pela biblioteca PQC. A diferença frente a
> Nielsen, portanto, decorre da implementação/otimização (`-Og`, *clock* 160 MHz, variante e
> versão da liboqs 0.15.0), não de aceleração de *hash*."

### Controle opcional (se quiser fechar empiricamente)

- Rodar **SPHINCS+-SHAKE-128f** (Keccak) como controle frente ao **SPHINCS+-SHA2-128f**:
  ambos em software aqui, então a diferença mede SHA-256 C vs Keccak C, não HW.
- *Experimento de aceleração* (fora do escopo atual, **não** aplicado para não alterar o
  submódulo portado): registrar `OQS_SHA2_set_callbacks` apontando para o SHA por hardware do
  mbedtls e remedir o SPHINCS+-SHA2 — quantificaria o ganho potencial do acelerador.

## 3. Comando de reprodução de ponta a ponta

```bash
export WOLFSSL_ROOT="/caminho/para/wolfssl"
git submodule update --init --recursive        # liboqs em 97f6b86 (0.15.0)
make pqc-report                                 # build + flash + energia + relatório
# Falcon KeyGen N=1000 (~2h cada) é o gargalo; encurte com:
make pqc-report N_KEYGEN_STOCH=300              # ~37 min de KeyGen por Falcon
```

Saída final: `resultados_energia/energia_<ts>_relatorio.md`.

## 4. Desenho experimental estratificado por variância

Para os percentis de cauda (p95/p99) serem confiáveis, **N é estratificado por
(esquema, operação)** num único build (tabela `plan_for()` em `main/bench_pqc.cpp`);
o CSV é emitido em *streaming* (uma linha por iteração), então N grande não estoura
a `.bss`. Defaults (overrides por env no `Makefile`):

| Classe | Operações | N | Macro (override) |
|---|---|--:|---|
| Determinística (CV<1%) | ML-DSA KeyGen/Verify; Falcon Sign/Verify; SPHINCS+ KeyGen/Sign/Verify | **30** | `N_DETERMINISTIC` |
| Estocástica — sweep | ML-DSA Sign por tamanho (9 tamanhos) | **100/tam** | `N_SIGN_SWEEP` |
| Estocástica — cauda | ML-DSA Sign FIXO em 256 B (`Type=TailFixed256`) | **1000** | `N_SIGN_TAIL` |
| Estocástica — keygen | Falcon-512/1024 KeyGen | **1000** | `N_KEYGEN_STOCH` |

- O bloco de cauda (`Type=TailFixed256`, 256 B) permite estimar p95/p99 com IC
  estreito, isolado do efeito de tamanho; o sweep (`Type=Full`) permite a regressão
  média×tamanho da assinatura. O `graficos/analise_estatistica.py` (repo da
  dissertação) separa os dois pela coluna `Type`.
- Schema CSV inalterado: `Config,Operation,StringSize,Type,Iteration,Time_us,HeapUsed,StackUsed`.
  `First/Subsequent` foram unificados em `Type=Full` (os scripts agregam por
  `(Config,Operation[,StringSize])`, agnósticos a `Type`).
- A forma de medir `Time_us`/`HeapUsed`/`StackUsed` **não mudou** (auto-teste
  `##CALIB##` mantido).

### 4.1 Semente do RNG (reprodutibilidade)

Por padrão a liboqs usa um **CTR_DRBG (mbedTLS) semeado com semente fixa por
execução** (`PQC_RNG_SEED`, default **20260623**), e o firmware registra no log
`##RNG_SEED## seed=<n> mode=CTR_DRBG_seeded_deterministic`. A semente é aplicada
**uma única vez** e o stream é consumido continuamente — nunca reinicializado por
operação. Isso é essencial: resetar a semente por `Sign` tornaria todo `Sign` da
mesma mensagem/chave idêntico (CV=0) e apagaria a cauda do *rejection sampling*
(ML-DSA) / da gaussiana (Falcon). Semeando uma vez, a variância é preservada **e**
a execução inteira é reprodutível. Overrides:

```bash
make pqc-report PQC_RNG_SEED=42     # outra semente fixa
make pqc-report LIBOQS_HW_RNG=1     # volta ao RNG de HW (esp_fill_random), não-determinístico
```

### 4.2 `Reject_iters` (T5) — fora do escopo desta build

A coluna opcional `Reject_iters` (contagem de tentativas até a aceitação no
*rejection sampling* do ML-DSA / rejeições da gaussiana no Falcon KeyGen) **não foi
instrumentada**: exigiria *fork*/patch das implementações internas da liboqs
(`ml_dsa`/`falcon`), que é um submódulo portado e fixado (97f6b86). Conforme o
critério "não forçar sem fork", a explicação mecanística da cauda fica como trabalho
futuro; o schema permanece em 8 colunas. (Se for instrumentado depois, basta
acrescentar `Reject_iters` ao fim de cada linha — retrocompatível com os scripts.)
