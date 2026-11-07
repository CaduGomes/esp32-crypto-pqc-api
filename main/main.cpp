// ============================================================
// CORREÇÃO COMPLETA - main.cpp (CryptoTest)
// Medição correta de memória para ESP32C6
// ============================================================
#include <stdio.h>
#include <string.h>
#include "CryptoAPI.h"
#include "esp_system.h"
#include <esp_log.h>
#include <esp_task_wdt.h>
#include <freertos/FreeRTOS.h>
#include <freertos/task.h>
#include <freertos/idf_additions.h>   // pxTaskGetStackStart
#include <esp_timer.h>
#include <esp_heap_caps.h>
#include <string.h>
#include "../experiments/test_strings_exact.h"
#include <driver/gpio.h>
#include <cmath>
#include <algorithm>

static const char *TAG = "CryptoTest";

#define MY_RSA_KEY_SIZE 2048
#define MY_RSA_EXPONENT 65537

#ifdef FAST_BENCH
  #define NUM_KEY_GENERATIONS   2
  #define NUM_SIGN_TESTS        2
  #define NUM_VERIFY_TESTS      2
  #define FAST_MAX_CONFIGS      4   // só as 4 primeiras configs
  #define FAST_MAX_STRINGS      3   // só 3 tamanhos de mensagem (32, 64, 128 B)
#else
  #define NUM_KEY_GENERATIONS  10
  #define NUM_SIGN_TESTS       10
  #define NUM_VERIFY_TESTS     10
  #define FAST_MAX_CONFIGS     INT_MAX
  #define FAST_MAX_STRINGS     INT_MAX
#endif

CryptoAPI crypto_api;

// ============================================================
// ESTRUTURA DE MEDIÇÃO CORRIGIDA - V4 (USANDO MONITOR LOCAL)
// ============================================================
// SOLUÇÃO: Usar heap_caps_monitor_local_minimum_free_size_start/stop
// que cria um contexto local de monitoramento, igual ao código das bibliotecas.
typedef struct {
    size_t heap_before;
    size_t heap_after;
    size_t heap_used;      // Heap usado durante operação (pico local)
    UBaseType_t stack_hwm_before;
    UBaseType_t stack_hwm_after;
    size_t stack_used;     // Stack usado durante operação
    int64_t time_start;
    int64_t time_end;
} MemoryMeasurement;

// Reset do high-water-mark de stack: uxTaskGetStackHighWaterMark() é cumulativo
// desde o início da task e nunca reseta, fazendo a stack/op medir ~0. Repintamos
// a região LIVRE da stack (abaixo do frame atual) com o padrão 0xA5 do FreeRTOS
// para "zerar" o watermark e medir o pico de CADA operação. Stack descendente:
// pxTaskGetStackStart() é o endereço mais baixo. Piso sistemático ~GUARD bytes.
#define STACK_FILL_BYTE   0xA5u
#define STACK_PAINT_GUARD 256

// Função para iniciar medição
static inline void start_measurement(MemoryMeasurement* m) {
    heap_caps_check_integrity_all(true);
    vTaskDelay(pdMS_TO_TICKS(10));

    // Reseta o watermark repintando a região livre da stack
    {
        uint8_t *stack_start = pxTaskGetStackStart(NULL);
        uint8_t *paint_top   = (uint8_t *)__builtin_frame_address(0) - STACK_PAINT_GUARD;
        if (paint_top > stack_start)
            memset(stack_start, STACK_FILL_BYTE, (size_t)(paint_top - stack_start));
    }

    // Captura stack HWM antes da operação (logo após repintar)
    m->stack_hwm_before = uxTaskGetStackHighWaterMark(NULL);

    // Inicia monitoramento local (reseta o contador de mínimo)
    heap_caps_monitor_local_minimum_free_size_start();

    m->heap_before = esp_get_minimum_free_heap_size();
    m->time_start = esp_timer_get_time();
}

// Função para finalizar medição
static inline void end_measurement(MemoryMeasurement* m) {
    m->time_end = esp_timer_get_time();
    m->heap_after = esp_get_minimum_free_heap_size();

    // Para monitoramento local
    heap_caps_monitor_local_minimum_free_size_stop();

    // Captura stack HWM depois da operação
    m->stack_hwm_after = uxTaskGetStackHighWaterMark(NULL);

    heap_caps_check_integrity_all(true);
    vTaskDelay(pdMS_TO_TICKS(10));

    // Calcula heap usado (pico durante a operação)
    m->heap_used = (m->heap_before > m->heap_after) ?
                   (m->heap_before - m->heap_after) : 0;

    // Calcula stack usado (menor HWM = mais stack usado).
    // UNIDADE: StackType_t = uint8_t (1 byte) no ESP-IDF, logo o HWM já vem em
    // BYTES — NÃO multiplicar por 4 (o antigo "* 4" inflava 4× o valor).
    m->stack_used = (m->stack_hwm_before > m->stack_hwm_after) ?
                    (size_t)(m->stack_hwm_before - m->stack_hwm_after) : 0;
}

// ============================================================
// AUTO-TESTE DE CALIBRAÇÃO DA MEDIÇÃO DE STACK
// Mesmo teste do bench_pqc.cpp: consome um buffer de tamanho conhecido e mede
// com o mesmo mecanismo. Se vier ~4× maior, o "* 4" regrediu. noinline, volatile
// e a escrita byte a byte impedem o compilador de eliminar o buffer; o valor
// 0x5A difere do fill 0xA5, então o watermark para em buf[0].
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
    heap_caps_monitor_local_minimum_free_size_stop();  // fecha o monitor aberto no start
    size_t medido = (m.stack_hwm_before > m.stack_hwm_after)
                  ? (size_t)(m.stack_hwm_before - m.stack_hwm_after) : 0;
    int delta = (int)medido - (int)CALIB_BUF_BYTES;
    ESP_LOGI(TAG, "##CALIB## buf_esperado_bytes=%u stack_medido_bytes=%zu overhead_frame_bytes=%d razao_x100=%d",
             (unsigned)CALIB_BUF_BYTES, medido, delta,
             (int)((medido * 100ULL) / CALIB_BUF_BYTES));
    // ±8 KB separa com folga o caso correto (~40 KB) do bug de unidade (~160 KB).
    int erro_abs = delta < 0 ? -delta : delta;
    if (erro_abs <= 8192)
        ESP_LOGI(TAG, "##CALIB## RESULTADO=OK (medido ~ esperado; unidade em bytes)");
    else
        ESP_LOGE(TAG, "##CALIB## RESULTADO=FALHA (esperava ~%u B; bug de unidade?)", (unsigned)CALIB_BUF_BYTES);
}

// ============================================================
// ESTRUTURAS DE MÉTRICAS
// ============================================================
typedef struct {
    // Métricas de geração de chaves
    struct {
        int64_t time_us;
        size_t heap_start;
        size_t heap_end;
        size_t heap_used;
        size_t stack_used;
    } key_generation[NUM_KEY_GENERATIONS];
    
    // Métricas detalhadas de memória
    struct {
        size_t heap_base;           // Heap antes de qualquer operação
        size_t heap_after_init;     // Heap após init
        size_t heap_after_keygen;   // Heap após gerar chave
        size_t heap_after_first_sign;   // Heap após primeira assinatura
        size_t heap_after_first_verify; // Heap após primeira verificação
        
        size_t memory_init;         // Heap alocado pelo init
        size_t memory_keygen;       // Heap alocado pela keygen
        size_t memory_first_sign;   // Heap alocado na primeira sign
        size_t memory_first_verify; // Heap alocado na primeira verify
        size_t memory_total;        // Total (heap persistente + stack pico)

        size_t stack_init;          // Stack usado no init
        size_t stack_keygen;        // Stack usado na keygen
        size_t stack_first_sign;    // Stack usado na primeira sign
        size_t stack_first_verify;  // Stack usado na primeira verify

        size_t heap_persistent;     // Heap que ficou alocado
        size_t stack_peak;          // Stack máximo usado
    } memory_profile;
    
    // Métricas para cada tamanho de string
    struct {
        size_t string_size;
        
        struct {
            int64_t time_us;
            size_t heap_used;
            size_t stack_used;
        } first_signature;

        struct {
            int64_t time_us;
            size_t heap_used;
            size_t stack_used;
        } first_verification;

        struct {
            int64_t time_us;
            size_t heap_used;
            size_t stack_used;
        } subsequent_signatures[NUM_SIGN_TESTS - 1];

        struct {
            int64_t time_us;
            size_t heap_used;
            size_t stack_used;
        } subsequent_verifications[NUM_VERIFY_TESTS - 1];
        
    } string_tests[NUM_TEST_STRINGS];
    
} TestMetrics;

typedef struct {
    Libraries lib;
    Algorithms algo;
    Hashes hash;
    int rsa_key_size;
    const char* name;
    TestMetrics metrics;
} TestConfig;

// ============================================================
// CONFIGURAÇÕES DE TESTE
// ============================================================
// ============================================================
// Escopo clássico CURADO para o confronto direto com a PQC (T6).
// Mesma bancada, mesmos 9 tamanhos de mensagem e mesma metodologia de energia
// que o bench_pqc.cpp. SHA-256 em todas (alinhado ao bench PQC). Subconjunto
// escolhido para permitir DUAS leituras do overhead PQC vs clássico:
//   • ECDSA P-256 ACELERADO por hardware (mbedtls/wolfssl usam o ECC do IDF) e
//   • ECDSA P-256 SOFTWARE PURO (micro-ecc) → confronto "SW puro vs SW puro"
//     com a liboqs (que também roda sem aceleração nesta build, ver
//     REPRODUCIBILITY.md). Isso desinfla o fator "40x" reportado no Cap. 4.
// EdDSA Ed25519 e RSA-2048 entram como referências do baseline clássico.
// O leque completo (P-521, brainpool, EdDSA-448, RSA-4096, variantes SHA-512)
// está no histórico do git — reative acrescentando a linha desejada.
// ============================================================
TestConfig test_configs[] = {
    // ── ECDSA P-256 acelerado por HW (ECC do ESP-IDF) ──
    {Libraries::MBEDTLS_LIB, Algorithms::ECDSA_SECP256R1, Hashes::MY_SHA_256, 0, "MBEDTLS_ECDSA_P256_SHA256"},
    {Libraries::WOLFSSL_LIB, Algorithms::ECDSA_SECP256R1, Hashes::MY_SHA_256, 0, "WOLFSSL_LIB_ECDSA_P256_SHA256"},

    // ── ECDSA P-256 SOFTWARE PURO (comparação limpa com a PQC) ──
    {Libraries::MICROECC_LIB, Algorithms::ECDSA_SECP256R1, Hashes::MY_SHA_256, 0, "MICROECC_LIB_ECDSA_P256_SHA256"},

    // ── EdDSA Ed25519 ──
    {Libraries::WOLFSSL_LIB, Algorithms::EDDSA_25519, Hashes::MY_SHA_256, 0, "WOLFSSL_LIB_EDDSA_25519"},

    // ── RSA-2048 (referência clássica) ──
    {Libraries::MBEDTLS_LIB, Algorithms::RSA, Hashes::MY_SHA_256, 2048, "MBEDTLS_RSA_2048_SHA256"},
};

// ============================================================
// FUNÇÃO AUXILIAR
// ============================================================
void heap_stabilize() {
    heap_caps_check_integrity_all(true);
    vTaskDelay(pdMS_TO_TICKS(50));
}

// ============================================================
// PERFIL DE MEMÓRIA CORRIGIDO
// ============================================================
void execute_memory_profiling(TestConfig* config) {
    TestMetrics* metrics = &config->metrics;
    memset(&metrics->memory_profile, 0, sizeof(metrics->memory_profile));
    MemoryMeasurement m;
    
    ESP_LOGI(TAG, "\n=== PROFILING DE MEMÓRIA: %s ===", config->name);
    
    // ========== BASELINE ==========
    heap_stabilize();
    size_t heap_baseline = heap_caps_get_free_size(MALLOC_CAP_8BIT);

    metrics->memory_profile.heap_base = heap_baseline;

    ESP_LOGI(TAG, "Baseline - Heap livre: %zu bytes", heap_baseline);

    // ========== INIT ==========
    start_measurement(&m);
    crypto_api.init(config->lib, config->algo, config->hash, 0);
    end_measurement(&m);

    metrics->memory_profile.heap_after_init = m.heap_after;
    metrics->memory_profile.memory_init = m.heap_used;
    metrics->memory_profile.stack_init = m.stack_used;

    ESP_LOGI(TAG, "Init - Heap: %zu bytes, Stack: %zu bytes", m.heap_used, m.stack_used);

    // ========== KEYGEN ==========
    start_measurement(&m);
    if (config->algo == Algorithms::RSA) {
        crypto_api.gen_rsa_keys(config->rsa_key_size, MY_RSA_EXPONENT);
    } else {
        crypto_api.gen_keys();
    }
    end_measurement(&m);

    metrics->memory_profile.heap_after_keygen = m.heap_after;
    metrics->memory_profile.memory_keygen = m.heap_used;
    metrics->memory_profile.stack_keygen = m.stack_used;

    ESP_LOGI(TAG, "KeyGen - Heap: %zu bytes, Stack: %zu bytes", m.heap_used, m.stack_used);

    // ========== PRIMEIRA ASSINATURA ==========
    static const unsigned char test_msg[] = "Memory profiling test";
    size_t test_msg_len = sizeof(test_msg) - 1;
    unsigned char test_signature[512];
    memset(test_signature, 0, sizeof(test_signature));
    size_t test_sig_len = sizeof(test_signature);

    start_measurement(&m);
    int ret = crypto_api.sign(test_msg, test_msg_len, test_signature, &test_sig_len);
    end_measurement(&m);

    if (ret != 0) {
        ESP_LOGE(TAG, "Sign failed: %d", ret);
    }

    metrics->memory_profile.heap_after_first_sign = m.heap_after;
    metrics->memory_profile.memory_first_sign = m.heap_used;
    metrics->memory_profile.stack_first_sign = m.stack_used;

    ESP_LOGI(TAG, "Sign - Heap: %zu bytes, Stack: %zu bytes", m.heap_used, m.stack_used);

    // ========== PRIMEIRA VERIFICAÇÃO ==========
    start_measurement(&m);
    ret = crypto_api.verify(test_msg, test_msg_len, test_signature, test_sig_len);
    end_measurement(&m);

    if (ret != 0) {
        ESP_LOGE(TAG, "Verify failed: %d", ret);
    }

    metrics->memory_profile.heap_after_first_verify = m.heap_after;
    metrics->memory_profile.memory_first_verify = m.heap_used;
    metrics->memory_profile.stack_first_verify = m.stack_used;

    ESP_LOGI(TAG, "Verify - Heap: %zu bytes, Stack: %zu bytes", m.heap_used, m.stack_used);
    
    // ========== CALCULAR FOOTPRINT TOTAL ==========
    size_t heap_final = heap_caps_get_free_size(MALLOC_CAP_8BIT);
    metrics->memory_profile.heap_persistent = (heap_baseline > heap_final) ? 
                                              (heap_baseline - heap_final) : 0;
    
    // Stack pico = maior consumo medido entre as 4 operações (cada uma já
    // medida por-operação via reset do watermark). A fórmula antiga (HWM
    // cumulativo inicial-final do config) dava valores espúrios.
    size_t sp_peak = metrics->memory_profile.stack_init;
    if (metrics->memory_profile.stack_keygen       > sp_peak) sp_peak = metrics->memory_profile.stack_keygen;
    if (metrics->memory_profile.stack_first_sign   > sp_peak) sp_peak = metrics->memory_profile.stack_first_sign;
    if (metrics->memory_profile.stack_first_verify > sp_peak) sp_peak = metrics->memory_profile.stack_first_verify;
    metrics->memory_profile.stack_peak = sp_peak;
    
    metrics->memory_profile.memory_total = metrics->memory_profile.heap_persistent + 
                                          metrics->memory_profile.stack_peak;
    
    // ========== RESULTADO FINAL ==========
    ESP_LOGI(TAG, "\n=== RESULTADO FINAL ===");
    ESP_LOGI(TAG, "FOOTPRINT DE MEMÓRIA:");
    ESP_LOGI(TAG, "  Heap persistente:  %zu bytes", metrics->memory_profile.heap_persistent);
    ESP_LOGI(TAG, "  Stack pico usado:  %zu bytes", metrics->memory_profile.stack_peak);
    ESP_LOGI(TAG, "  TOTAL:             %zu bytes", metrics->memory_profile.memory_total);
    ESP_LOGI(TAG, "\nDETALHAMENTO POR FASE (heap delta):");
    ESP_LOGI(TAG, "  Init:   %zu bytes", metrics->memory_profile.memory_init);
    ESP_LOGI(TAG, "  KeyGen: %zu bytes", metrics->memory_profile.memory_keygen);
    ESP_LOGI(TAG, "  Sign:   %zu bytes", metrics->memory_profile.memory_first_sign);
    ESP_LOGI(TAG, "  Verify: %zu bytes", metrics->memory_profile.memory_first_verify);
    
    // Limpar
    crypto_api.close();
    heap_stabilize();
}

// ============================================================
// MEDIÇÕES SILENCIOSAS (sem mudanças significativas)
// ============================================================
void execute_silent_measurements(TestConfig* config) {
    TestMetrics* metrics = &config->metrics;
    MemoryMeasurement m;
    
    // ========== FASE 1: GERAÇÃO DE CHAVES (10x) ==========
    for (int k = 0; k < NUM_KEY_GENERATIONS; k++) {
        ESP_LOGI(TAG, "##KEYGEN## k=%d total=%d name=%s", k+1, NUM_KEY_GENERATIONS, config->name);
        if (k > 0) {
            crypto_api.close();
            heap_stabilize();
        }

        start_measurement(&m);
        
        int ret = crypto_api.init(config->lib, config->algo, config->hash, 0);
        if (ret == 0) {
            if (config->algo == Algorithms::RSA) {
                ret = crypto_api.gen_rsa_keys(config->rsa_key_size, MY_RSA_EXPONENT);
            } else {
                ret = crypto_api.gen_keys();
            }
        }
        
        end_measurement(&m);
        
        metrics->key_generation[k].time_us = m.time_end - m.time_start;
        metrics->key_generation[k].heap_start = m.heap_before;
        metrics->key_generation[k].heap_end = m.heap_after;
        metrics->key_generation[k].heap_used = m.heap_used;
        metrics->key_generation[k].stack_used = m.stack_used;
    }
    
    // ========== FASE 2: ASSINATURA E VERIFICAÇÃO ==========
    int num_strings = (NUM_TEST_STRINGS < FAST_MAX_STRINGS) ? NUM_TEST_STRINGS : FAST_MAX_STRINGS;
    for (int s = 0; s < num_strings; s++) {
        const unsigned char* msg = (const unsigned char*)test_strings[s];
        size_t msg_len = test_string_sizes[s];

        metrics->string_tests[s].string_size = msg_len;

        size_t sig_size = crypto_api.get_signature_size();
        unsigned char* signature = (unsigned char*)malloc(sig_size);
        if (signature == NULL) {
            ESP_LOGE(TAG, "Failed to allocate signature buffer");
            continue;
        }
        memset(signature, 0, sig_size);
        size_t sig_len = sig_size;

        // === ASSINATURAS ===
        for (int i = 0; i < NUM_SIGN_TESTS; i++) {
            sig_len = sig_size;

            start_measurement(&m);
            int ret = crypto_api.sign(msg, msg_len, signature, &sig_len);
            end_measurement(&m);

            if (ret != 0) {
                ESP_LOGE(TAG, "Sign failed: %d", ret);
            }

            // Usar heap_used e stack_used para capturar pico de memória
            if (i == 0) {
                metrics->string_tests[s].first_signature.time_us = m.time_end - m.time_start;
                metrics->string_tests[s].first_signature.heap_used = m.heap_used;
                metrics->string_tests[s].first_signature.stack_used = m.stack_used;
            } else {
                metrics->string_tests[s].subsequent_signatures[i-1].time_us = m.time_end - m.time_start;
                metrics->string_tests[s].subsequent_signatures[i-1].heap_used = m.heap_used;
                metrics->string_tests[s].subsequent_signatures[i-1].stack_used = m.stack_used;
            }
        }

        // === VERIFICAÇÕES ===
        for (int i = 0; i < NUM_VERIFY_TESTS; i++) {
            start_measurement(&m);
            int ret = crypto_api.verify(msg, msg_len, signature, sig_len);
            end_measurement(&m);

            if (ret != 0) {
                ESP_LOGE(TAG, "Verify failed: %d", ret);
            }

            // Usar heap_used e stack_used para capturar pico de memória
            if (i == 0) {
                metrics->string_tests[s].first_verification.time_us = m.time_end - m.time_start;
                metrics->string_tests[s].first_verification.heap_used = m.heap_used;
                metrics->string_tests[s].first_verification.stack_used = m.stack_used;
            } else {
                metrics->string_tests[s].subsequent_verifications[i-1].time_us = m.time_end - m.time_start;
                metrics->string_tests[s].subsequent_verifications[i-1].heap_used = m.heap_used;
                metrics->string_tests[s].subsequent_verifications[i-1].stack_used = m.stack_used;
            }
        }

        free(signature);
    }
    
    crypto_api.close();
}

// ============================================================
// FUNÇÕES DE ESTATÍSTICAS
// ============================================================
typedef struct {
    int64_t min;
    int64_t max;
    int64_t avg;
    int64_t median;
    int64_t std_dev;
} TimeStats;

// NOTA: ordena `values` in-place (necessário para a mediana ser a mediana de
// verdade, e não a amostra do meio na ordem cronológica).
TimeStats calculate_stats(int64_t* values, int count) {
    TimeStats stats = {0};
    if (count == 0) return stats;

    std::sort(values, values + count);
    stats.min = values[0];
    stats.max = values[count - 1];
    stats.median = (count % 2) ? values[count / 2]
                               : (values[count / 2 - 1] + values[count / 2]) / 2;

    int64_t sum = 0;
    for (int i = 0; i < count; i++) {
        sum += values[i];
    }
    stats.avg = sum / count;

    double variance_sum = 0.0;
    for (int i = 0; i < count; i++) {
        double diff = (double)(values[i] - stats.avg);
        variance_sum += diff * diff;
    }
    // Desvio AMOSTRAL (n-1), alinhado ao analyze_pqc_stats.py (statistics.stdev).
    stats.std_dev = (count > 1) ? (int64_t)sqrt(variance_sum / (count - 1)) : 0;

    return stats;
}

// ============================================================
// IMPRESSÃO DE RESULTADOS
// ============================================================
void print_all_results() {
    int all_configs = sizeof(test_configs) / sizeof(TestConfig);
    int num_configs = (all_configs < FAST_MAX_CONFIGS) ? all_configs : FAST_MAX_CONFIGS;
    
    ESP_LOGI(TAG, "\n");
    ESP_LOGI(TAG, "=======================================================");
    ESP_LOGI(TAG, "         RESULTADOS COMPLETOS - ANÁLISE DETALHADA     ");
    ESP_LOGI(TAG, "=======================================================");
    
    for (int cfg = 0; cfg < num_configs; cfg++) {
        TestConfig* config = &test_configs[cfg];
        TestMetrics* metrics = &config->metrics;
        
        ESP_LOGI(TAG, "\n=======================================================");
        ESP_LOGI(TAG, "Configuração: %s", config->name);
        ESP_LOGI(TAG, "=======================================================");
        
        // === PERFIL DE MEMÓRIA ===
        ESP_LOGI(TAG, "\n--- PERFIL DE MEMÓRIA ---");
        ESP_LOGI(TAG, "Footprint Total:          %zu bytes", 
                 metrics->memory_profile.memory_total);
        ESP_LOGI(TAG, "  - Heap persistente:     %zu bytes", 
                 metrics->memory_profile.heap_persistent);
        ESP_LOGI(TAG, "  - Stack pico:           %zu bytes", 
                 metrics->memory_profile.stack_peak);
        ESP_LOGI(TAG, "\nDetalhamento Heap por fase:");
        ESP_LOGI(TAG, "  - Init:                 %zu bytes", 
                 metrics->memory_profile.memory_init);
        ESP_LOGI(TAG, "  - KeyGen:               %zu bytes", 
                 metrics->memory_profile.memory_keygen);
        ESP_LOGI(TAG, "  - 1ª Sign:              %zu bytes", 
                 metrics->memory_profile.memory_first_sign);
        ESP_LOGI(TAG, "  - 1ª Verify:            %zu bytes",
                 metrics->memory_profile.memory_first_verify);
        ESP_LOGI(TAG, "\nDetalhamento Stack por fase:");
        ESP_LOGI(TAG, "  - Init:                 %zu bytes",
                 metrics->memory_profile.stack_init);
        ESP_LOGI(TAG, "  - KeyGen:               %zu bytes",
                 metrics->memory_profile.stack_keygen);
        ESP_LOGI(TAG, "  - 1ª Sign:              %zu bytes",
                 metrics->memory_profile.stack_first_sign);
        ESP_LOGI(TAG, "  - 1ª Verify:            %zu bytes",
                 metrics->memory_profile.stack_first_verify);

        // === GERAÇÃO DE CHAVES ===
        ESP_LOGI(TAG, "\n--- GERAÇÃO DE CHAVES ---");
        int64_t key_times[NUM_KEY_GENERATIONS];
        for (int i = 0; i < NUM_KEY_GENERATIONS; i++) {
            key_times[i] = metrics->key_generation[i].time_us;
        }
        TimeStats key_stats = calculate_stats(key_times, NUM_KEY_GENERATIONS);
        
        ESP_LOGI(TAG, "Estatísticas:");
        ESP_LOGI(TAG, "  Avg: %.2f ms", key_stats.avg / 1000.0);
        ESP_LOGI(TAG, "  Min: %.2f ms", key_stats.min / 1000.0);
        ESP_LOGI(TAG, "  Max: %.2f ms", key_stats.max / 1000.0);
        ESP_LOGI(TAG, "  Std: %.2f ms", key_stats.std_dev / 1000.0);
        
        // === FORMATO CSV ===
        ESP_LOGI(TAG, "\n--- CSV DATA ---");
        ESP_LOGI(TAG, "Config,Operation,StringSize,Type,Iteration,Time_us,HeapUsed,StackUsed");

        // Key generation
        for (int i = 0; i < NUM_KEY_GENERATIONS; i++) {
            ESP_LOGI(TAG, "%s,KeyGen,0,Full,%d,%lld,%zu,%zu",
                     config->name, i,
                     metrics->key_generation[i].time_us,
                     metrics->key_generation[i].heap_used,
                     metrics->key_generation[i].stack_used);
        }

        // Sign/Verify por tamanho de string
        int num_strings = (NUM_TEST_STRINGS < FAST_MAX_STRINGS) ? NUM_TEST_STRINGS : FAST_MAX_STRINGS;
        for (int s = 0; s < num_strings; s++) {
            // Primeira assinatura
            ESP_LOGI(TAG, "%s,Sign,%zu,First,0,%lld,%zu,%zu",
                     config->name,
                     metrics->string_tests[s].string_size,
                     metrics->string_tests[s].first_signature.time_us,
                     metrics->string_tests[s].first_signature.heap_used,
                     metrics->string_tests[s].first_signature.stack_used);

            // Assinaturas subsequentes
            for (int i = 0; i < NUM_SIGN_TESTS - 1; i++) {
                ESP_LOGI(TAG, "%s,Sign,%zu,Subsequent,%d,%lld,%zu,%zu",
                         config->name,
                         metrics->string_tests[s].string_size,
                         i + 1,
                         metrics->string_tests[s].subsequent_signatures[i].time_us,
                         metrics->string_tests[s].subsequent_signatures[i].heap_used,
                         metrics->string_tests[s].subsequent_signatures[i].stack_used);
            }

            // Primeira verificação
            ESP_LOGI(TAG, "%s,Verify,%zu,First,0,%lld,%zu,%zu",
                     config->name,
                     metrics->string_tests[s].string_size,
                     metrics->string_tests[s].first_verification.time_us,
                     metrics->string_tests[s].first_verification.heap_used,
                     metrics->string_tests[s].first_verification.stack_used);

            // Verificações subsequentes
            for (int i = 0; i < NUM_VERIFY_TESTS - 1; i++) {
                ESP_LOGI(TAG, "%s,Verify,%zu,Subsequent,%d,%lld,%zu,%zu",
                         config->name,
                         metrics->string_tests[s].string_size,
                         i + 1,
                         metrics->string_tests[s].subsequent_verifications[i].time_us,
                         metrics->string_tests[s].subsequent_verifications[i].heap_used,
                         metrics->string_tests[s].subsequent_verifications[i].stack_used);
            }
        }
    }
    
    ESP_LOGI(TAG, "\n=======================================================");
    ESP_LOGI(TAG, "                   FIM DOS RESULTADOS                 ");
    ESP_LOGI(TAG, "=======================================================");
}

// ============================================================
// EXECUÇÃO COMPLETA DOS TESTES
// ============================================================
void perform_complete_tests() {
    int all_configs = sizeof(test_configs) / sizeof(TestConfig);
    int num_configs = (all_configs < FAST_MAX_CONFIGS) ? all_configs : FAST_MAX_CONFIGS;

    #define LED_PIN GPIO_NUM_8
    gpio_set_direction(LED_PIN, GPIO_MODE_OUTPUT);

#ifdef FAST_BENCH
    ESP_LOGI(TAG, "*** FAST_BENCH: %d configs, %d keygens, %d strings ***",
             num_configs, NUM_KEY_GENERATIONS, FAST_MAX_STRINGS);
#endif

    // FASE 1: PERFIL DE MEMÓRIA
    ESP_LOGI(TAG, "\n>>> FASE 1: PROFILING DE MEMÓRIA <<<\n");
    for (int cfg = 0; cfg < num_configs; cfg++) {
        ESP_LOGI(TAG, "##PROGRESS## fase=1 cfg=%d total=%d name=%s", cfg+1, num_configs, test_configs[cfg].name);
        gpio_set_level(LED_PIN, 1);
        execute_memory_profiling(&test_configs[cfg]);
        gpio_set_level(LED_PIN, 0);
        vTaskDelay(pdMS_TO_TICKS(100));
    }

    // FASE 2: MEDIÇÕES DE PERFORMANCE
    ESP_LOGI(TAG, "\n>>> FASE 2: MEDIÇÕES DE PERFORMANCE <<<\n");
    for (int cfg = 0; cfg < num_configs; cfg++) {
        ESP_LOGI(TAG, "##PROGRESS## fase=2 cfg=%d total=%d name=%s", cfg+1, num_configs, test_configs[cfg].name);
        gpio_set_level(LED_PIN, cfg % 2);
        execute_silent_measurements(&test_configs[cfg]);
        vTaskDelay(pdMS_TO_TICKS(100));
    }
    
    gpio_set_level(LED_PIN, 0);
    
    // FASE 3: IMPRESSÃO DE RESULTADOS
    vTaskDelay(pdMS_TO_TICKS(1000));
    print_all_results();
}

// ============================================================
// MAIN
// ============================================================
extern "C" void app_main(void) {
    esp_task_wdt_deinit();
    
    ESP_LOGI(TAG, "\n=======================================================");
    ESP_LOGI(TAG, "  ESP32C6 Crypto Benchmark v2.2 - MEMORY CORRECTED    ");
    ESP_LOGI(TAG, "=======================================================");
    ESP_LOGI(TAG, "Heap inicial: %lu bytes", heap_caps_get_free_size(MALLOC_CAP_8BIT));
    // Confirma a unidade da pilha antes de qualquer medição.
    run_stack_calibration();

    ESP_LOGI(TAG, "Iniciando em 5 segundos...");
    
    vTaskDelay(pdMS_TO_TICKS(5000));
    
    perform_complete_tests();
    
    ESP_LOGI(TAG, "\n*** BENCHMARK FINALIZADO ***");
    ESP_LOGI(TAG, "Heap final: %lu bytes", heap_caps_get_free_size(MALLOC_CAP_8BIT));
    
    while(1) {
        vTaskDelay(pdMS_TO_TICKS(10000));
    }
}
