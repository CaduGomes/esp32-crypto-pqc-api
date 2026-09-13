// ============================================================
// bench_pqc.cpp — Benchmark exclusivo de algoritmos pós-quânticos
// ESP32C6 | liboqs | NIST FIPS 204/205/206 + SPHINCS+
//
// Compilar com: PQC_BENCH=1 idf.py build
// ============================================================
#include <stdio.h>
#include <string.h>
#include <cmath>
#include "CryptoAPI.h"
#include "LiboqsModule.h"          // liboqs_rng_seed_value/mode (registro do seed)
#include "esp_system.h"
#include "esp_log.h"
#include "esp_task_wdt.h"
#include "esp_timer.h"
#include "esp_heap_caps.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "freertos/idf_additions.h"   // pxTaskGetStackStart
#include "driver/gpio.h"
#include "../experiments/test_strings_exact.h"

static const char *TAG = "BenchPQC";

// ============================================================
// ITERAÇÕES — N ESTRATIFICADO POR CLASSE DE VARIÂNCIA
//
// Em vez de um N global, cada (esquema, operação) recebe um N adequado à sua
// dispersão, num ÚNICO build (a tabela plan_for() despacha por algoritmo). O
// CSV é emitido em STREAMING (uma linha por iteração, na hora), então N pode ser
// grande sem estourar a .bss — não há mais arrays estáticos dimensionados por N.
//
//   N_DETERMINISTIC (30)   ops com CV<1%: ML-DSA KeyGen/Verify; Falcon
//                          Sign/Verify; todo o SPHINCS+.
//   N_SIGN_SWEEP    (100)  Sign do ML-DSA por tamanho (9 tamanhos) → regressão
//                          média×tamanho com poder estatístico (Type=Full).
//   N_SIGN_TAIL     (1000) bloco de cauda do ML-DSA Sign FIXO em 256 B
//                          (Type=TailFixed256) → p95/p99 com IC estreito.
//   N_KEYGEN_STOCH  (1000) KeyGen do Falcon (gaussiana sobre NTRU); 300 é
//                          meio-termo aceitável se 1000 (~2h) for proibitivo.
//
// Reduza tudo via FAST_BENCH=1 (smoke test). Overrides por env no Makefile.
// SLH-DSA / SPHINCS+ 256-bit podem levar >60 s por assinatura (fora do escopo).
// ============================================================
#ifdef FAST_BENCH
  // Smoke test: exercita TODOS os caminhos (sweep + cauda + keygen estocástico)
  // com N minúsculo, sem custo de bancada.
  #define N_DETERMINISTIC  2
  #define N_SIGN_SWEEP     2
  #define N_SIGN_TAIL      4
  #define N_KEYGEN_STOCH   4
#else
  #ifndef N_DETERMINISTIC
    #define N_DETERMINISTIC 30
  #endif
  #ifndef N_SIGN_SWEEP
    #define N_SIGN_SWEEP 100
  #endif
  #ifndef N_SIGN_TAIL
    #define N_SIGN_TAIL 1000
  #endif
  #ifndef N_KEYGEN_STOCH
    #define N_KEYGEN_STOCH 1000
  #endif
  // Variantes 's' (small signature) do SPHINCS+/SLH-DSA: Sign na casa de
  // dezenas de segundos. N=30x9 tamanhos seria >6h SÓ para elas. N=3 basta
  // para a comparação de ORDEM DE GRANDEZA que o modo exploratório busca.
  #ifndef N_SLOW_SIGN
    #define N_SLOW_SIGN 3
  #endif
  // LMS/XMSS: KeyGen constrói a árvore de Merkle inteira (2^10 = 1024 chaves
  // OTS) → ordens de grandeza mais caro que qualquer outro KeyGen do bench.
  // N=5 dá média e dispersão sem dominar o tempo de bancada.
  #ifndef N_STATEFUL_KEYGEN
    #define N_STATEFUL_KEYGEN 5
  #endif
#endif
#ifdef FAST_BENCH
  #define N_SLOW_SIGN 1
  #define N_STATEFUL_KEYGEN 1
#endif

// Plano de N por operação para um esquema. n_sign_tail=0 ⇒ sem bloco de cauda.
typedef struct {
    int n_keygen;     // KeyGen (StringSize=0, Type=Full)
    int n_sign;       // Sign por tamanho de mensagem (9 tamanhos, Type=Full)
    int n_verify;     // Verify por tamanho de mensagem (9 tamanhos, Type=Full)
    int n_sign_tail;  // Sign extra FIXO em 256 B (Type=TailFixed256); 0 = nenhum
} BenchPlan;

static BenchPlan plan_for(Algorithms a) {
    // Default: tudo determinístico (Falcon Sign/Verify, SPHINCS+ inteiro, etc.)
    BenchPlan p = { N_DETERMINISTIC, N_DETERMINISTIC, N_DETERMINISTIC, 0 };
    switch (a) {
        // ML-DSA: Sign é estocástico (rejection sampling) → sweep N alto por
        // tamanho + bloco de cauda em 256 B. KeyGen/Verify são determinísticos.
        case ML_DSA: case ML_DSA_44: case ML_DSA_65: case ML_DSA_87:
            p.n_sign      = N_SIGN_SWEEP;
            p.n_sign_tail = N_SIGN_TAIL;
            break;
        // Falcon: KeyGen é estocástico (gaussiana) → N alto, sem laço de tamanho.
        // Sign/Verify são determinísticos.
        case FALCON: case FALCON_512: case FALCON_1024:
            p.n_keygen    = N_KEYGEN_STOCH;
            break;
        // Multivariadas (3ª rodada): Sign resolve um sistema linear e REPETE
        // quando a solução não existe → estocástico, como o ML-DSA. São rápidas
        // (ordem de ms), então o sweep + cauda custa segundos, não horas.
        case MAYO_1: case MAYO_2:
        case SNOVA_24_5_4: case SNOVA_25_8_3:
        case UOV_OV_IP_PKC_SKC:
            p.n_sign      = N_SIGN_SWEEP;
            p.n_sign_tail = N_SIGN_TAIL;
            break;
        // Sign lentíssimo → reduz SÓ o Sign; KeyGen/Verify seguem com N cheio.
        // Dois grupos caem aqui:
        //  (a) variantes 's' (small signature): o tradeoff f/s troca Sign por
        //      Verify e tamanho.
        //  (b) TODAS as variantes SHAKE. MEDIDO em 07/set/2026 no C6:
        //      shake_128f leva ~5 MINUTOS por assinatura contra ~5,6 s da
        //      sha2_128f — 50x. O RISC-V do C6 não tem acelerador de Keccak e
        //      o Keccak-f[1600] opera em lanes de 64 bits num core de 32.
        //      Sem esta linha, um único config SHAKE consome ~1,6 h da bancada.
        case SPHINCS_SHA2_128S: case SPHINCS_SHA2_192S: case SPHINCS_SHA2_256S:
        case SPHINCS_SHAKE_128F: case SPHINCS_SHAKE_192F: case SPHINCS_SHAKE_256F:
        case SPHINCS_SHAKE_128S: case SPHINCS_SHAKE_192S: case SPHINCS_SHAKE_256S:
        case SLH_DSA_SHAKE_128F: case SLH_DSA_SHAKE_192F: case SLH_DSA_SHAKE_256F:
        case SLH_DSA_SHA2_128S: case SLH_DSA_SHA2_192S: case SLH_DSA_SHA2_256S:
        case SLH_DSA_SHAKE_128S: case SLH_DSA_SHAKE_192S: case SLH_DSA_SHAKE_256S:
            p.n_sign      = N_SLOW_SIGN;
            break;
        // LMS/XMSS (SP 800-208): orçamento FINITO de 2^10 = 1024 assinaturas
        // por chave. O bench gasta n_sign*9 = 270 — dentro do limite, com
        // folga para o round-trip de validação. NÃO aumentar n_sign acima de
        // 113 (113*9 = 1017) sem subir a altura da árvore em WolfsslModule.
        case LMS_L1_H10_W4: case XMSS_SHA2_10_256:
            p.n_keygen = N_STATEFUL_KEYGEN;
            p.n_sign   = (N_DETERMINISTIC > 113) ? 113 : N_DETERMINISTIC;
            break;
        default:
            break;
    }
    return p;
}

CryptoAPI crypto_api;

// ============================================================
// MEDIÇÃO DE MEMÓRIA
// ============================================================
typedef struct {
    size_t heap_before;
    size_t heap_after;
    size_t heap_used;
    UBaseType_t stack_hwm_before;
    UBaseType_t stack_hwm_after;
    size_t stack_used;
    int64_t time_start;
    int64_t time_end;
} MemoryMeasurement;

// ── Reset do high-water-mark de stack ───────────────────────────────────
// uxTaskGetStackHighWaterMark() é CUMULATIVO desde o início da task e nunca
// reseta — por isso a stack/operação media ~0 (só a operação mais profunda
// de toda a execução registrava algo). Aqui repintamos a região LIVRE da
// stack (abaixo do frame atual) com o padrão de preenchimento 0xA5 do
// FreeRTOS, "zerando" o watermark para medir o pico de CADA operação.
// Stack descendente (portSTACK_GROWTH=-1): pxTaskGetStackStart() é o endereço
// mais baixo; pintamos de lá até GUARD bytes abaixo do frame vivo atual.
// Há um piso sistemático de ~GUARD bytes (irrelevante: ops PQC usam KBs).
//
// UNIDADE: no ESP-IDF (port RISC-V e Xtensa) portSTACK_TYPE é uint8_t, logo
// StackType_t tem 1 byte e uxTaskGetStackHighWaterMark() já retorna BYTES — NÃO
// palavras. Por isso NÃO se multiplica por 4 (o antigo "* 4" inflava 4× o stack,
// fazendo Sign do ML-DSA reportar >200 KB > tamanho da própria pilha da task).
// Validado pelo auto-teste ##CALIB## em app_main.
#define STACK_FILL_BYTE   0xA5u
#define STACK_PAINT_GUARD 256

static inline void start_measurement(MemoryMeasurement *m) {
    heap_caps_check_integrity_all(true);
    vTaskDelay(pdMS_TO_TICKS(10));
    {
        uint8_t *stack_start = pxTaskGetStackStart(NULL);
        uint8_t *paint_top   = (uint8_t *)__builtin_frame_address(0) - STACK_PAINT_GUARD;
        if (paint_top > stack_start)
            memset(stack_start, STACK_FILL_BYTE, (size_t)(paint_top - stack_start));
    }
    m->stack_hwm_before = uxTaskGetStackHighWaterMark(NULL);
    heap_caps_monitor_local_minimum_free_size_start();
    m->heap_before = esp_get_minimum_free_heap_size();
    m->time_start = esp_timer_get_time();
}

static inline void end_measurement(MemoryMeasurement *m) {
    m->time_end = esp_timer_get_time();
    m->heap_after = esp_get_minimum_free_heap_size();
    heap_caps_monitor_local_minimum_free_size_stop();
    m->stack_hwm_after = uxTaskGetStackHighWaterMark(NULL);
    heap_caps_check_integrity_all(true);
    vTaskDelay(pdMS_TO_TICKS(10));
    m->heap_used = (m->heap_before > m->heap_after) ?
                   (m->heap_before - m->heap_after) : 0;
    // StackType_t = 1 byte no ESP-IDF → o HWM já está em bytes (sem "* 4").
    m->stack_used = (m->stack_hwm_before > m->stack_hwm_after) ?
                    (size_t)(m->stack_hwm_before - m->stack_hwm_after) : 0;
}

// ============================================================
// AUTO-TESTE DE CALIBRAÇÃO DA MEDIÇÃO DE STACK
// Aloca um buffer de tamanho CONHECIDO na pilha e mede com o MESMO mecanismo
// (start/end_measurement). O valor medido deve bater (dentro de poucos KB de
// overhead de frame) com CALIB_BUF_BYTES. Se vier ~4× maior, o bug de unidade
// (multiplicação indevida por 4) regrediu. noinline + volatile + touch byte a
// byte impedem o compilador de eliminar/encolher o buffer. Preenche com 0x5A
// (≠ 0xA5 do fill) para que o watermark pare exatamente em buf[0].
// ============================================================
#define CALIB_BUF_BYTES 40000u

static void __attribute__((noinline)) calib_consume_stack(MemoryMeasurement *m) {
    volatile uint8_t buf[CALIB_BUF_BYTES];
    for (size_t i = 0; i < CALIB_BUF_BYTES; i++) buf[i] = 0x5Au;
    __asm__ __volatile__("" :: "r"(buf) : "memory");
    // Mede o HWM no ponto mais profundo, antes do frame ser desempilhado.
    m->stack_hwm_after = uxTaskGetStackHighWaterMark(NULL);
}

static void run_stack_calibration() {
    MemoryMeasurement m;
    start_measurement(&m);          // repinta região livre + lê HWM antes
    calib_consume_stack(&m);        // consome CALIB_BUF_BYTES e lê HWM depois
    size_t medido = (m.stack_hwm_before > m.stack_hwm_after)
                  ? (size_t)(m.stack_hwm_before - m.stack_hwm_after) : 0;
    int delta = (int)medido - (int)CALIB_BUF_BYTES;
    ESP_LOGI(TAG, "##CALIB## buf_esperado_bytes=%u stack_medido_bytes=%zu overhead_frame_bytes=%d razao_x100=%d",
             (unsigned)CALIB_BUF_BYTES, medido, delta,
             (int)((medido * 100ULL) / CALIB_BUF_BYTES));
    // Banda de aceite simétrica: o medido fica a poucas centenas de bytes do
    // esperado (overhead de frame somado; GUARD/fronteira do watermark subtraído),
    // então pode vir um pouco ACIMA ou ABAIXO. ±8 KB separa com folga o caso
    // correto (~40 KB) do bug de unidade (~160 KB, 4×).
    int erro_abs = delta < 0 ? -delta : delta;
    if (erro_abs <= 8192)
        ESP_LOGI(TAG, "##CALIB## RESULTADO=OK (medido ~ esperado; unidade em bytes)");
    else
        ESP_LOGE(TAG, "##CALIB## RESULTADO=FALHA (esperava ~%u B; bug de unidade?)", (unsigned)CALIB_BUF_BYTES);
}

// ============================================================
// ESTRUTURAS DE MÉTRICAS
// ============================================================
// Sem arrays por-iteração: as métricas de cada iteração vão direto pro CSV
// (streaming). Aqui guardamos só o perfil de memória (1 amostra por op, fase 1)
// e os contadores de validação round-trip (T8).
typedef struct {
    struct {
        size_t heap_base;
        size_t heap_after_init;
        size_t heap_after_keygen;
        size_t heap_after_first_sign;
        size_t heap_after_first_verify;
        size_t memory_init;
        size_t memory_keygen;
        size_t memory_first_sign;
        size_t memory_first_verify;
        size_t memory_total;
        size_t stack_init;
        size_t stack_keygen;
        size_t stack_first_sign;
        size_t stack_first_verify;
        size_t heap_persistent;
        size_t stack_peak;
        size_t sig_size;
        size_t pub_key_size;
        size_t priv_key_size;
    } memory_profile;

    // Validação round-trip (T8): para cada Sign medido, um Verify (não cronometrado)
    // confirma que a assinatura recém-gerada é aceita. Contabiliza sucessos/total
    // por config, dando lastro de correção às implementações portadas.
    struct {
        int roundtrip_total;   // nº de pares Sign→Verify executados
        int roundtrip_ok;      // nº que verificou como válido
        int verify_neg_total;  // (opcional) nº de testes de rejeição executados
        int verify_neg_ok;     // nº que rejeitou corretamente assinatura adulterada
    } validation;
} TestMetrics;

typedef struct {
    Libraries lib;
    Algorithms algo;
    const char *name;
    TestMetrics metrics;
} TestConfig;

// ============================================================
// CONFIGURAÇÕES PQC
// ============================================================
// ============================================================
// Escopo da tese: 3 algoritmos-núcleo (Nível 1 NIST) + 3 exploratórios
// (Níveis 3/5). Os demais (Falcon padded, SPHINCS+/SLH-DSA 192/256 e a
// variante 's') ficam FORA por tempo de execução proibitivo (sign de
// minutos) — o array completo está no histórico do git. Para reativar,
// basta acrescentar a linha do algoritmo desejado aqui.
// Ordem: núcleo primeiro (se a coleta for interrompida, o essencial já saiu).
// ============================================================
// Um único build cobre todo o desenho estratificado (ver plan_for()): não há
// mais modo FOCUS — N é despachado por esquema/operação em runtime.
#ifndef PQC_EXPLORE_PART
#define PQC_EXPLORE_PART 0
#endif

#if defined(PQC_EXPLORE_UOV)
// ============================================================
// PERFIL UOV ISOLADO (PQC_EXPLORE_UOV=1, sdkconfig.explore-uov)
// UOV e MAYO têm perfis de memória OPOSTOS e não cabem no mesmo firmware do
// C6 (431 KB de RAM): MAYO aloca ~145 KB na STACK, UOV aloca ~278 KB no HEAP.
// Este build usa stack pequena para deixar heap para o UOV.
// ============================================================
TestConfig pqc_configs[] = {
    {Libraries::LIBOQS_LIB, Algorithms::UOV_OV_IP_PKC_SKC, "LIBOQS_UOV_OV_IP_PKC_SKC"},
};
#elif defined(PQC_EXPLORE)
// ============================================================
// MODO EXPLORATÓRIO (PQC_EXPLORE=1) — NÃO é o escopo da tese.
// Responde duas perguntas abertas, sem tocar no conjunto curado acima:
//
//  (a) "existe variante do SPHINCS+ mais rápida que a sha2_128f?"
//      Contrasta o mesmo nível 1 em 4 eixos:
//        sha2_128f   = referência já medida (5,60 s Sign / 336 ms Verify)
//        shake_128f  = SHA2 vs SHAKE. O RISC-V do C6 não tem acelerador de
//                      Keccak, e o Keccak-f[1600] é de lanes de 64 bits →
//                      hipótese: SHAKE PERDE. Este run mede.
//        sha2_128s   = tradeoff f/s. Sign muito mais lento (N_SLOW_SIGN),
//                      mas Verify e tamanho de assinatura bem melhores.
//        slh_dsa_sha2_128f = o FIPS 205 FINAL vs a submissão de 2022.
//                      Devem empatar; se não empatarem, é achado.
//
//  (b) multivariadas da 3ª rodada (mai/2026): perfil oposto ao dos reticulados
//      — assinatura minúscula, chave pública grande. UOV entra só na variante
//      pkc_skc: as outras têm pk de 278 KB a 2,8 MB (não cabem nos 512 KB do C6).
// ============================================================
// ── Divisão em duas execuções (PQC_EXPLORE_PART) ────────────────────────────
// Motivo: o run inteiro leva ~5,4 h e um brownout no meio derruba tudo o que
// vinha depois (aconteceu em 07/set/2026, no SNOVA da 3ª hora). Quebrar limita
// o raio de dano.
//
// CUSTO DA QUEBRA — registrar na metodologia: o CTR_DRBG é semeado UMA vez por
// EXECUÇÃO (ver LiboqsModule.cpp), então cada algoritmo consome um trecho do
// stream que depende do que rodou antes dele. Ao quebrar em duas execuções,
// o primeiro algoritmo de cada parte passa a receber o mesmo trecho inicial.
// Isso não enviesa médias, mas a reprodutibilidade exata passa a depender de
// manter ESTA mesma composição de partes.
//
//   PART=1 (~2,4 h) hash-based + MAYO   — rápidos, baixo risco
//   PART=2 (~3,0 h) SNOVA + LMS + XMSS  — os caros
//   sem PART      (~5,4 h) tudo numa execução só (comparável aos runs antigos)
#if PQC_EXPLORE_PART == 1
TestConfig pqc_configs[] = {
    {Libraries::LIBOQS_LIB, Algorithms::SPHINCS_SHA2_128F,  "LIBOQS_SPHINCS_SHA2_128F"},
    {Libraries::LIBOQS_LIB, Algorithms::SLH_DSA_SHA2_128F,  "LIBOQS_SLH_DSA_SHA2_128F"},
    {Libraries::LIBOQS_LIB, Algorithms::SPHINCS_SHA2_128S,  "LIBOQS_SPHINCS_SHA2_128S"},
    {Libraries::LIBOQS_LIB, Algorithms::MAYO_1,             "LIBOQS_MAYO_1"},
    {Libraries::LIBOQS_LIB, Algorithms::MAYO_2,             "LIBOQS_MAYO_2"},
};
#elif PQC_EXPLORE_PART == 2
TestConfig pqc_configs[] = {
    {Libraries::LIBOQS_LIB,  Algorithms::SNOVA_24_5_4,      "LIBOQS_SNOVA_24_5_4"},
    {Libraries::LIBOQS_LIB,  Algorithms::SNOVA_25_8_3,      "LIBOQS_SNOVA_25_8_3"},
    {Libraries::WOLFSSL_LIB, Algorithms::LMS_L1_H10_W4,     "WOLFSSL_LMS_L1_H10_W4"},
    {Libraries::WOLFSSL_LIB, Algorithms::XMSS_SHA2_10_256,  "WOLFSSL_XMSS_SHA2_10_256"},
};
#else
TestConfig pqc_configs[] = {
    // ── (a) SPHINCS+ / SLH-DSA — nível 1, 4 eixos de comparação ──
    {Libraries::LIBOQS_LIB, Algorithms::SPHINCS_SHA2_128F,  "LIBOQS_SPHINCS_SHA2_128F"},
    // SPHINCS+-SHAKE-128f REMOVIDO do run cheio. MEDIDO em 07/set/2026 no C6:
    // 315,0 s POR ASSINATURA contra 5,6 s da sha2_128f — 56x. Com N=30x9 seriam
    // ~24 h só para este config. O número acima já basta para a tese: o RISC-V
    // do C6 não tem acelerador de Keccak e o Keccak-f[1600] opera em lanes de
    // 64 bits num core de 32. Reabilitar só se houver interesse específico, e
    // aí num único tamanho de mensagem.
    {Libraries::LIBOQS_LIB, Algorithms::SLH_DSA_SHA2_128F,  "LIBOQS_SLH_DSA_SHA2_128F"},
    {Libraries::LIBOQS_LIB, Algorithms::SPHINCS_SHA2_128S,  "LIBOQS_SPHINCS_SHA2_128S"},

    // ── (b) Multivariadas — 3ª rodada do onramp NIST ──
    {Libraries::LIBOQS_LIB, Algorithms::MAYO_1,            "LIBOQS_MAYO_1"},
    {Libraries::LIBOQS_LIB, Algorithms::MAYO_2,            "LIBOQS_MAYO_2"},
    {Libraries::LIBOQS_LIB, Algorithms::SNOVA_24_5_4,      "LIBOQS_SNOVA_24_5_4"},
    {Libraries::LIBOQS_LIB, Algorithms::SNOVA_25_8_3,      "LIBOQS_SNOVA_25_8_3"},
    // UOV NÃO entra aqui: precisa de ~278 KB de heap (pk_t) e este build tem
    // stack de 320 KB p/ o MAYO, sobrando ~111 KB. Ver make pqc-explore-uov.

    // MAYO-3/MAYO-5 removidos: a stack de keygen (367 KB e 822 KB) excede a
    // RAM TOTAL do C6 (431 KB). Ver oqsconfig.h. Resultado em si p/ a tese.

    // ── (c) Hash-based COM ESTADO — SP 800-208, backend wolfSSL ──
    // Únicas assinaturas PQ APROVADAS que faltavam no testbed. Contraste
    // direto com o SPHINCS+ (mesma base de segurança — hash — mas sem estado):
    // espera-se Sign muito mais rápido e assinatura muito menor, ao custo de
    // um orçamento finito de assinaturas por chave.
    {Libraries::WOLFSSL_LIB, Algorithms::LMS_L1_H10_W4,    "WOLFSSL_LMS_L1_H10_W4"},
    {Libraries::WOLFSSL_LIB, Algorithms::XMSS_SHA2_10_256, "WOLFSSL_XMSS_SHA2_10_256"},
};
#endif  // PQC_EXPLORE_PART
#else
TestConfig pqc_configs[] = {
    // ── Núcleo — Nível 1 NIST (comparação direta com o baseline clássico) ──
    {Libraries::LIBOQS_LIB, Algorithms::ML_DSA_44,         "LIBOQS_ML_DSA_44"},
    {Libraries::LIBOQS_LIB, Algorithms::FALCON_512,        "LIBOQS_FALCON_512"},
    {Libraries::LIBOQS_LIB, Algorithms::SPHINCS_SHA2_128F, "LIBOQS_SPHINCS_SHA2_128F"},

    // ── Exploratório — Níveis 3/5 (escalonamento opcional) ──
    {Libraries::LIBOQS_LIB, Algorithms::ML_DSA_65,   "LIBOQS_ML_DSA_65"},
    {Libraries::LIBOQS_LIB, Algorithms::ML_DSA_87,   "LIBOQS_ML_DSA_87"},
    {Libraries::LIBOQS_LIB, Algorithms::FALCON_1024, "LIBOQS_FALCON_1024"},
};
#endif  // PQC_EXPLORE

static void heap_stabilize() {
    heap_caps_check_integrity_all(true);
    vTaskDelay(pdMS_TO_TICKS(50));
}

// ============================================================
// PERFIL DE MEMÓRIA
// Usa alocação dinâmica para o buffer de assinatura — necessário
// pois PQC pode ter assinaturas de até ~50 KB (SPHINCS+ 256).
// ============================================================
static void execute_memory_profiling(TestConfig *config) {
    TestMetrics *metrics = &config->metrics;
    memset(&metrics->memory_profile, 0, sizeof(metrics->memory_profile));
    MemoryMeasurement m;

    ESP_LOGI(TAG, "\n=== PROFILING: %s ===", config->name);

    heap_stabilize();
    size_t heap_baseline = heap_caps_get_free_size(MALLOC_CAP_8BIT);
    metrics->memory_profile.heap_base = heap_baseline;

    // INIT
    start_measurement(&m);
    int ret = crypto_api.init(config->lib, config->algo, Hashes::MY_SHA_256, 0);
    end_measurement(&m);
    if (ret != 0) { ESP_LOGE(TAG, "Init failed"); return; }
    metrics->memory_profile.heap_after_init = m.heap_after;
    metrics->memory_profile.memory_init     = m.heap_used;
    metrics->memory_profile.stack_init      = m.stack_used;

    // KEYGEN
    start_measurement(&m);
    ret = crypto_api.gen_keys();
    end_measurement(&m);
    if (ret != 0) { ESP_LOGE(TAG, "KeyGen failed"); crypto_api.close(); return; }
    metrics->memory_profile.heap_after_keygen = m.heap_after;
    metrics->memory_profile.memory_keygen     = m.heap_used;
    metrics->memory_profile.stack_keygen      = m.stack_used;

    // Tamanhos dos artefatos criptográficos
    size_t sig_max_len  = (size_t)crypto_api.get_signature_size();
    metrics->memory_profile.sig_size      = sig_max_len;
    metrics->memory_profile.pub_key_size  = crypto_api.get_public_key_size();
    metrics->memory_profile.priv_key_size = crypto_api.get_private_key_size();

    // Aloca buffer de assinatura dinamicamente (PQC pode exigir >17 KB)
    unsigned char *sig_buf = (unsigned char *)malloc(sig_max_len);
    if (!sig_buf) {
        ESP_LOGE(TAG, "Sem heap para sig_buf (%zu bytes)", sig_max_len);
        crypto_api.close();
        return;
    }

    static const unsigned char test_msg[] = "Memory profiling test message PQC";
    size_t test_msg_len = sizeof(test_msg) - 1;
    size_t sig_len = sig_max_len;

    // SIGN
    start_measurement(&m);
    ret = crypto_api.sign(test_msg, test_msg_len, sig_buf, &sig_len);
    end_measurement(&m);
    if (ret != 0) ESP_LOGE(TAG, "Sign failed: %d", ret);
    metrics->memory_profile.heap_after_first_sign   = m.heap_after;
    metrics->memory_profile.memory_first_sign       = m.heap_used;
    metrics->memory_profile.stack_first_sign        = m.stack_used;

    // VERIFY
    start_measurement(&m);
    ret = crypto_api.verify(test_msg, test_msg_len, sig_buf, sig_len);
    end_measurement(&m);
    if (ret != 0) ESP_LOGE(TAG, "Verify failed: %d", ret);
    metrics->memory_profile.heap_after_first_verify   = m.heap_after;
    metrics->memory_profile.memory_first_verify       = m.heap_used;
    metrics->memory_profile.stack_first_verify        = m.stack_used;

    free(sig_buf);

    // Heap persistente (contexto + chaves ainda alocados antes do close)
    size_t heap_final = heap_caps_get_free_size(MALLOC_CAP_8BIT);
    metrics->memory_profile.heap_persistent =
        (heap_baseline > heap_final) ? (heap_baseline - heap_final) : 0;

    // Pico de stack = maior consumo medido entre as 4 operações (cada uma já
    // medida por-operação via reset do watermark em start_measurement). A
    // antiga fórmula (HWM cumulativo inicial-final do config) dava valores
    // espúrios (chegava a ~200 KB, a stack inteira).
    size_t sp_peak = metrics->memory_profile.stack_init;
    if (metrics->memory_profile.stack_keygen       > sp_peak) sp_peak = metrics->memory_profile.stack_keygen;
    if (metrics->memory_profile.stack_first_sign   > sp_peak) sp_peak = metrics->memory_profile.stack_first_sign;
    if (metrics->memory_profile.stack_first_verify > sp_peak) sp_peak = metrics->memory_profile.stack_first_verify;
    metrics->memory_profile.stack_peak = sp_peak;

    metrics->memory_profile.memory_total =
        metrics->memory_profile.heap_persistent + metrics->memory_profile.stack_peak;

    ESP_LOGI(TAG, "Heap persistente: %zu | Stack pico: %zu | Total: %zu",
             metrics->memory_profile.heap_persistent,
             metrics->memory_profile.stack_peak,
             metrics->memory_profile.memory_total);
    ESP_LOGI(TAG, "Tamanhos: sig=%zu | pubkey=%zu | privkey=%zu",
             metrics->memory_profile.sig_size,
             metrics->memory_profile.pub_key_size,
             metrics->memory_profile.priv_key_size);

    crypto_api.close();
    heap_stabilize();
}

// ============================================================
// MEDIÇÕES DE PERFORMANCE — STREAMING (uma linha CSV por iteração)
//
// Cada iteração é emitida na hora como uma linha do schema
//   Config,Operation,StringSize,Type,Iteration,Time_us,HeapUsed,StackUsed
// Type=Full nos blocos normais; Type=TailFixed256 no bloco de cauda do ML-DSA
// Sign em 256 B. Nada é bufferizado → N pode ser arbitrário (sem .bss por N).
// Para o resumo legível mantemos só acumuladores correntes (sem guardar amostras;
// os percentis vêm do analise_estatistica.py consumindo o CSV).
// ============================================================
typedef struct { int n; int64_t sum, min, max; } Acc;
static inline void acc_reset(Acc *a) { a->n = 0; a->sum = 0; a->min = 0; a->max = 0; }
static inline void acc_add(Acc *a, int64_t v) {
    if (a->n == 0) { a->min = a->max = v; }
    else { if (v < a->min) a->min = v; if (v > a->max) a->max = v; }
    a->sum += v; a->n++;
}

// Emite UMA linha CSV. Não começa com "Config,Op," só por acaso — é exatamente o
// formato que capture_c6.py / bench_energia.py esperam.
static inline void emit_csv(const char *name, const char *op, size_t size,
                            const char *type, int iter, const MemoryMeasurement *m) {
    ESP_LOGI(TAG, "%s,%s,%zu,%s,%d,%lld,%zu,%zu",
             name, op, size, type, iter,
             (long long)(m->time_end - m->time_start), m->heap_used, m->stack_used);
}

// Resumo legível por config (não-CSV: prefixos ##SUMMARY##/espaços não casam o
// parser). O perfil de memória vem da Fase 1 (já preenchido quando isto roda).
static void print_config_summary(TestConfig *config, BenchPlan plan,
                                 const Acc *kg, const Acc *sg, const Acc *vf) {
    TestMetrics *mp = &config->metrics;
    ESP_LOGI(TAG, "\n##SUMMARY## ===== %s =====", config->name);
    ESP_LOGI(TAG, "  Artefatos: sig=%zu pub=%zu priv=%zu bytes",
             mp->memory_profile.sig_size, mp->memory_profile.pub_key_size,
             mp->memory_profile.priv_key_size);
    ESP_LOGI(TAG, "  Memoria: heap_persistente=%zu stack_pico=%zu total=%zu bytes",
             mp->memory_profile.heap_persistent, mp->memory_profile.stack_peak,
             mp->memory_profile.memory_total);
    ESP_LOGI(TAG, "  Plano N: keygen=%d sign_por_tamanho=%d verify_por_tamanho=%d sign_cauda256=%d",
             plan.n_keygen, plan.n_sign, plan.n_verify, plan.n_sign_tail);
    if (kg->n) ESP_LOGI(TAG, "  KeyGen ms avg/min/max: %.3f / %.3f / %.3f (n=%d)",
                        (kg->sum / (double)kg->n) / 1000.0, kg->min / 1000.0, kg->max / 1000.0, kg->n);
    if (sg->n) ESP_LOGI(TAG, "  Sign   ms avg/min/max: %.3f / %.3f / %.3f (n=%d; inclui cauda)",
                        (sg->sum / (double)sg->n) / 1000.0, sg->min / 1000.0, sg->max / 1000.0, sg->n);
    if (vf->n) ESP_LOGI(TAG, "  Verify ms avg/min/max: %.3f / %.3f / %.3f (n=%d)",
                        (vf->sum / (double)vf->n) / 1000.0, vf->min / 1000.0, vf->max / 1000.0, vf->n);
    int rt_t = mp->validation.roundtrip_total, rt_ok = mp->validation.roundtrip_ok;
    int ng_t = mp->validation.verify_neg_total, ng_ok = mp->validation.verify_neg_ok;
    ESP_LOGI(TAG, "  Validacao: roundtrip %d/%d%s rejeicao %d/%d%s",
             rt_ok, rt_t, (rt_t && rt_ok == rt_t) ? " OK" : " FALHA",
             ng_ok, ng_t, (ng_t && ng_ok == ng_t) ? " OK" : " FALHA");
    ESP_LOGI(TAG, "##VALIDATION## name=%s roundtrip_ok=%d roundtrip_total=%d neg_ok=%d neg_total=%d",
             config->name, rt_ok, rt_t, ng_ok, ng_t);
}

static void execute_streaming_measurements(TestConfig *config) {
    TestMetrics *metrics = &config->metrics;
    MemoryMeasurement m;
    memset(&metrics->validation, 0, sizeof(metrics->validation));  // T8
    BenchPlan plan = plan_for(config->algo);
    Acc kg, sg, vf; acc_reset(&kg); acc_reset(&sg); acc_reset(&vf);

    // ── KEYGEN (Type=Full, StringSize=0) ───────────────────────────────────
    // Falcon: n_keygen alto (estocástico/gaussiana). Demais: N_DETERMINISTIC.
    for (int k = 0; k < plan.n_keygen; k++) {
        // Progresso esparso: com N=1000 não inundamos o log/marks de KeyGen.
        if (k == 0 || (k + 1) % 50 == 0 || k + 1 == plan.n_keygen)
            ESP_LOGI(TAG, "##KEYGEN## k=%d total=%d name=%s", k + 1, plan.n_keygen, config->name);
        if (k > 0) { crypto_api.close(); heap_stabilize(); }
        start_measurement(&m);
        int ret = crypto_api.init(config->lib, config->algo, Hashes::MY_SHA_256, 0);
        if (ret == 0) ret = crypto_api.gen_keys();
        end_measurement(&m);
        if (ret != 0) { ESP_LOGE(TAG, "KeyGen %d failed", k); continue; }
        emit_csv(config->name, "KeyGen", 0, "Full", k, &m);
        acc_add(&kg, m.time_end - m.time_start);
    }
    // O contexto/chaves da última KeyGen seguem vivos para Sign/Verify.

    size_t sig_size = (size_t)crypto_api.get_signature_size();
    // Se a última KeyGen falhou, o contexto está inválido (sig_size == 0):
    // pular Sign/Verify em vez de rodar centenas de iterações fadadas ao erro.
    if (sig_size == 0) {
        ESP_LOGE(TAG, "Contexto invalido apos KeyGen — pulando Sign/Verify de %s",
                 config->name);
        crypto_api.close();
        print_config_summary(config, plan, &kg, &sg, &vf);
        return;
    }

    // ── SIGN + VERIFY por tamanho de mensagem (Type=Full) ───────────────────
    for (int s = 0; s < NUM_TEST_STRINGS; s++) {
        const unsigned char *msg = (const unsigned char *)test_strings[s];
        size_t msg_len = test_string_sizes[s];

        unsigned char *signature = (unsigned char *)malloc(sig_size);
        if (!signature) { ESP_LOGE(TAG, "Sem heap para signature (%zu bytes)", sig_size); continue; }
        memset(signature, 0, sig_size);
        size_t sig_len = sig_size;

        for (int i = 0; i < plan.n_sign; i++) {
            sig_len = sig_size;
            start_measurement(&m);
            int ret = crypto_api.sign(msg, msg_len, signature, &sig_len);
            end_measurement(&m);
            if (ret != 0) { ESP_LOGE(TAG, "Sign failed: %d", ret); continue; }
            emit_csv(config->name, "Sign", msg_len, "Full", i, &m);
            acc_add(&sg, m.time_end - m.time_start);

            // T8: round-trip NÃO-cronometrado só na 1ª iteração de cada tamanho
            // (lastro de correção sem dobrar o tempo da fase quando N é grande).
            if (i == 0) {
                metrics->validation.roundtrip_total++;
                if (crypto_api.verify(msg, msg_len, signature, sig_len) == 0)
                    metrics->validation.roundtrip_ok++;
            }
        }

        // T8: teste de rejeição — adultera 1 byte e exige reprovação; restaura
        // para o Verify cronometrado medir uma assinatura VÁLIDA.
        if (sig_len > 0) {
            size_t flip = sig_len / 2;
            unsigned char saved = signature[flip];
            signature[flip] ^= 0xFF;
            metrics->validation.verify_neg_total++;
            if (crypto_api.verify(msg, msg_len, signature, sig_len) != 0)
                metrics->validation.verify_neg_ok++;
            signature[flip] = saved;
        }

        for (int i = 0; i < plan.n_verify; i++) {
            start_measurement(&m);
            int ret = crypto_api.verify(msg, msg_len, signature, sig_len);
            end_measurement(&m);
            if (ret != 0) ESP_LOGE(TAG, "Verify failed: %d", ret);
            emit_csv(config->name, "Verify", msg_len, "Full", i, &m);
            acc_add(&vf, m.time_end - m.time_start);
        }

        free(signature);
    }

    // ── BLOCO DE CAUDA: ML-DSA Sign FIXO em 256 B (Type=TailFixed256) ───────
    // N grande num único tamanho → p95/p99 com IC estreito, isolado do efeito de
    // tamanho. O marcador na coluna Type permite ao analyze_pqc_stats.py
    // separar este bloco do sweep de 256 B (mesma config/op/tamanho).
    if (plan.n_sign_tail > 0) {
        const int s256 = 3;  // índice de 256 B em test_string_sizes[] {32,64,128,256,...}
        const unsigned char *msg = (const unsigned char *)test_strings[s256];
        size_t msg_len = test_string_sizes[s256];  // == 256
        unsigned char *signature = (unsigned char *)malloc(sig_size);
        if (signature) {
            size_t sig_len = sig_size;
            for (int i = 0; i < plan.n_sign_tail; i++) {
                if (i == 0 || (i + 1) % 100 == 0 || i + 1 == plan.n_sign_tail)
                    ESP_LOGI(TAG, "##TAIL## i=%d total=%d size=%zu name=%s",
                             i + 1, plan.n_sign_tail, msg_len, config->name);
                sig_len = sig_size;
                start_measurement(&m);
                int ret = crypto_api.sign(msg, msg_len, signature, &sig_len);
                end_measurement(&m);
                if (ret != 0) { ESP_LOGE(TAG, "Sign(tail) failed: %d", ret); continue; }
                emit_csv(config->name, "Sign", msg_len, "TailFixed256", i, &m);
                acc_add(&sg, m.time_end - m.time_start);
            }
            free(signature);
        } else {
            ESP_LOGE(TAG, "Sem heap p/ bloco de cauda (%zu bytes)", sig_size);
        }
    }

    crypto_api.close();
    print_config_summary(config, plan, &kg, &sg, &vf);
}

// ============================================================
// ORQUESTRAÇÃO
// ============================================================
static void run_pqc_bench() {
    int num_configs = sizeof(pqc_configs) / sizeof(TestConfig);

#define LED_PIN GPIO_NUM_8
    gpio_set_direction(LED_PIN, GPIO_MODE_OUTPUT);

#ifdef FAST_BENCH
    ESP_LOGI(TAG, "*** FAST_BENCH: %d configs (N reduzido p/ smoke test) ***", num_configs);
#endif

    ESP_LOGI(TAG, "\n>>> FASE 1: PROFILING DE MEMÓRIA <<<");
    for (int cfg = 0; cfg < num_configs; cfg++) {
        ESP_LOGI(TAG, "##PROGRESS## fase=1 cfg=%d total=%d name=%s",
                 cfg + 1, num_configs, pqc_configs[cfg].name);
        gpio_set_level(LED_PIN, 1);
        execute_memory_profiling(&pqc_configs[cfg]);
        gpio_set_level(LED_PIN, 0);
        vTaskDelay(pdMS_TO_TICKS(100));
    }

    // Cabeçalho CSV emitido UMA vez antes dos dados: capture_c6.py só passa a
    // gravar o CSV após vê-lo (bench_energia.py casa as linhas direto e ignora).
    ESP_LOGI(TAG, "\n>>> FASE 2: PERFORMANCE (streaming CSV) <<<");
    ESP_LOGI(TAG, "Config,Operation,StringSize,Type,Iteration,Time_us,HeapUsed,StackUsed");
    for (int cfg = 0; cfg < num_configs; cfg++) {
        ESP_LOGI(TAG, "##PROGRESS## fase=2 cfg=%d total=%d name=%s",
                 cfg + 1, num_configs, pqc_configs[cfg].name);
        gpio_set_level(LED_PIN, cfg % 2);
        execute_streaming_measurements(&pqc_configs[cfg]);
        vTaskDelay(pdMS_TO_TICKS(100));
    }

    gpio_set_level(LED_PIN, 0);
    vTaskDelay(pdMS_TO_TICKS(1000));
    ESP_LOGI(TAG, "\n=======================================================");
    ESP_LOGI(TAG, "             FIM DO BENCHMARK PQC                     ");
    ESP_LOGI(TAG, "=======================================================");
}

// ============================================================
// ENTRY POINT
// ============================================================
extern "C" void app_main(void) {
    esp_task_wdt_deinit();  // SLH-DSA 256-bit pode levar >60 s por sign

    ESP_LOGI(TAG, "\n=======================================================");
    ESP_LOGI(TAG, "  ESP32C6 PQC Benchmark — Apenas Pós-Quânticos        ");
    ESP_LOGI(TAG, "  ML-DSA | Falcon | SPHINCS+ | SLH-DSA                ");
    ESP_LOGI(TAG, "=======================================================");
    ESP_LOGI(TAG, "Heap inicial: %lu bytes", heap_caps_get_free_size(MALLOC_CAP_8BIT));

    // Reprodutibilidade: registra a config de RNG da liboqs (semente fixa por
    // execução por padrão; ver LiboqsModule.cpp). Copie o seed para o relatório.
    ESP_LOGI(TAG, "##RNG_SEED## seed=%lu mode=%s", liboqs_rng_seed_value(), liboqs_rng_mode());

    // Calibração da medição de stack antes de qualquer benchmark (provê lastro
    // de que a unidade está em bytes e o "* 4" não regrediu).
    run_stack_calibration();

    ESP_LOGI(TAG, "Iniciando em 5 segundos...");

    vTaskDelay(pdMS_TO_TICKS(5000));
    run_pqc_bench();

    ESP_LOGI(TAG, "\n*** BENCHMARK FINALIZADO ***");
    ESP_LOGI(TAG, "Heap final: %lu bytes", heap_caps_get_free_size(MALLOC_CAP_8BIT));
    while (1) vTaskDelay(pdMS_TO_TICKS(10000));
}
