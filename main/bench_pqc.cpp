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
#include "esp_system.h"
#include "esp_log.h"
#include "esp_task_wdt.h"
#include "esp_timer.h"
#include "esp_heap_caps.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "driver/gpio.h"
#include "../experiments/test_strings_exact.h"

static const char *TAG = "BenchPQC";

// ============================================================
// ITERAÇÕES
// Reduza via FAST_BENCH=1 para testes rápidos.
// SLH-DSA e SPHINCS+ 256-bit podem levar >60 s por assinatura.
// ============================================================
#ifdef FAST_BENCH
  #define NUM_KEY_GENERATIONS  2
  #define NUM_SIGN_TESTS       2
  #define NUM_VERIFY_TESTS     2
  #define FAST_MAX_CONFIGS     7    // ML-DSA (3) + Falcon (4)
  #define FAST_MAX_STRINGS     2    // 32 e 64 bytes
#else
  #define NUM_KEY_GENERATIONS  5
  #define NUM_SIGN_TESTS       5
  #define NUM_VERIFY_TESTS     5
  #define FAST_MAX_CONFIGS     INT_MAX
  #define FAST_MAX_STRINGS     INT_MAX
#endif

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

static inline void start_measurement(MemoryMeasurement *m) {
    heap_caps_check_integrity_all(true);
    vTaskDelay(pdMS_TO_TICKS(10));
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
    m->stack_used = (m->stack_hwm_before > m->stack_hwm_after) ?
                    (m->stack_hwm_before - m->stack_hwm_after) * 4 : 0;
}

// ============================================================
// ESTRUTURAS DE MÉTRICAS
// ============================================================
typedef struct {
    struct {
        int64_t time_us;
        size_t heap_used;
        size_t stack_used;
    } key_generation[NUM_KEY_GENERATIONS];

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

    struct {
        size_t string_size;
        struct { int64_t time_us; size_t heap_used; size_t stack_used; } first_signature;
        struct { int64_t time_us; size_t heap_used; size_t stack_used; } first_verification;
        struct { int64_t time_us; size_t heap_used; size_t stack_used; } subsequent_signatures[NUM_SIGN_TESTS - 1];
        struct { int64_t time_us; size_t heap_used; size_t stack_used; } subsequent_verifications[NUM_VERIFY_TESTS - 1];
    } string_tests[NUM_TEST_STRINGS];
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
TestConfig pqc_configs[] = {
    // ── ML-DSA (NIST FIPS 204 / Dilithium) ──────────────────
    {Libraries::LIBOQS_LIB, Algorithms::ML_DSA_44,  "LIBOQS_ML_DSA_44"},
    {Libraries::LIBOQS_LIB, Algorithms::ML_DSA_65,  "LIBOQS_ML_DSA_65"},
    {Libraries::LIBOQS_LIB, Algorithms::ML_DSA_87,  "LIBOQS_ML_DSA_87"},

    // ── Falcon (NIST FIPS 206) ────────────────────────────────
    {Libraries::LIBOQS_LIB, Algorithms::FALCON_512,         "LIBOQS_FALCON_512"},
    {Libraries::LIBOQS_LIB, Algorithms::FALCON_1024,        "LIBOQS_FALCON_1024"},
    {Libraries::LIBOQS_LIB, Algorithms::FALCON_PADDED_512,  "LIBOQS_FALCON_PADDED_512"},
    {Libraries::LIBOQS_LIB, Algorithms::FALCON_PADDED_1024, "LIBOQS_FALCON_PADDED_1024"},

    // ── SPHINCS+ SHA2 (hash-based, referência pré-padrão) ────
    {Libraries::LIBOQS_LIB, Algorithms::SPHINCS_SHA2_128F, "LIBOQS_SPHINCS_SHA2_128F"},
    {Libraries::LIBOQS_LIB, Algorithms::SPHINCS_SHA2_128S, "LIBOQS_SPHINCS_SHA2_128S"},
    {Libraries::LIBOQS_LIB, Algorithms::SPHINCS_SHA2_192F, "LIBOQS_SPHINCS_SHA2_192F"},
    {Libraries::LIBOQS_LIB, Algorithms::SPHINCS_SHA2_192S, "LIBOQS_SPHINCS_SHA2_192S"},
    {Libraries::LIBOQS_LIB, Algorithms::SPHINCS_SHA2_256F, "LIBOQS_SPHINCS_SHA2_256F"},
    {Libraries::LIBOQS_LIB, Algorithms::SPHINCS_SHA2_256S, "LIBOQS_SPHINCS_SHA2_256S"},

    // ── SPHINCS+ SHAKE ────────────────────────────────────────
    {Libraries::LIBOQS_LIB, Algorithms::SPHINCS_SHAKE_128F, "LIBOQS_SPHINCS_SHAKE_128F"},
    {Libraries::LIBOQS_LIB, Algorithms::SPHINCS_SHAKE_128S, "LIBOQS_SPHINCS_SHAKE_128S"},
    {Libraries::LIBOQS_LIB, Algorithms::SPHINCS_SHAKE_192F, "LIBOQS_SPHINCS_SHAKE_192F"},
    {Libraries::LIBOQS_LIB, Algorithms::SPHINCS_SHAKE_192S, "LIBOQS_SPHINCS_SHAKE_192S"},
    {Libraries::LIBOQS_LIB, Algorithms::SPHINCS_SHAKE_256F, "LIBOQS_SPHINCS_SHAKE_256F"},
    {Libraries::LIBOQS_LIB, Algorithms::SPHINCS_SHAKE_256S, "LIBOQS_SPHINCS_SHAKE_256S"},

    // ── SLH-DSA SHA2 (NIST FIPS 205) ─────────────────────────
    {Libraries::LIBOQS_LIB, Algorithms::SLH_DSA_SHA2_128F, "LIBOQS_SLH_DSA_SHA2_128F"},
    {Libraries::LIBOQS_LIB, Algorithms::SLH_DSA_SHA2_128S, "LIBOQS_SLH_DSA_SHA2_128S"},
    {Libraries::LIBOQS_LIB, Algorithms::SLH_DSA_SHA2_192F, "LIBOQS_SLH_DSA_SHA2_192F"},
    {Libraries::LIBOQS_LIB, Algorithms::SLH_DSA_SHA2_192S, "LIBOQS_SLH_DSA_SHA2_192S"},
    {Libraries::LIBOQS_LIB, Algorithms::SLH_DSA_SHA2_256F, "LIBOQS_SLH_DSA_SHA2_256F"},
    {Libraries::LIBOQS_LIB, Algorithms::SLH_DSA_SHA2_256S, "LIBOQS_SLH_DSA_SHA2_256S"},

    // ── SLH-DSA SHAKE (NIST FIPS 205) ────────────────────────
    {Libraries::LIBOQS_LIB, Algorithms::SLH_DSA_SHAKE_128F, "LIBOQS_SLH_DSA_SHAKE_128F"},
    {Libraries::LIBOQS_LIB, Algorithms::SLH_DSA_SHAKE_128S, "LIBOQS_SLH_DSA_SHAKE_128S"},
    {Libraries::LIBOQS_LIB, Algorithms::SLH_DSA_SHAKE_192F, "LIBOQS_SLH_DSA_SHAKE_192F"},
    {Libraries::LIBOQS_LIB, Algorithms::SLH_DSA_SHAKE_192S, "LIBOQS_SLH_DSA_SHAKE_192S"},
    {Libraries::LIBOQS_LIB, Algorithms::SLH_DSA_SHAKE_256F, "LIBOQS_SLH_DSA_SHAKE_256F"},
    {Libraries::LIBOQS_LIB, Algorithms::SLH_DSA_SHAKE_256S, "LIBOQS_SLH_DSA_SHAKE_256S"},
};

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
    UBaseType_t stack_hwm_initial = uxTaskGetStackHighWaterMark(NULL);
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

    UBaseType_t stack_hwm_final = uxTaskGetStackHighWaterMark(NULL);
    metrics->memory_profile.stack_peak =
        (stack_hwm_initial > stack_hwm_final) ?
        (stack_hwm_initial - stack_hwm_final) * 4 : 0;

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
// MEDIÇÕES DE PERFORMANCE
// ============================================================
static void execute_silent_measurements(TestConfig *config) {
    TestMetrics *metrics = &config->metrics;
    MemoryMeasurement m;

    // FASE 1: GERAÇÃO DE CHAVES
    for (int k = 0; k < NUM_KEY_GENERATIONS; k++) {
        ESP_LOGI(TAG, "##KEYGEN## k=%d total=%d name=%s", k + 1, NUM_KEY_GENERATIONS, config->name);
        if (k > 0) { crypto_api.close(); heap_stabilize(); }

        start_measurement(&m);
        int ret = crypto_api.init(config->lib, config->algo, Hashes::MY_SHA_256, 0);
        if (ret == 0) ret = crypto_api.gen_keys();
        end_measurement(&m);

        if (ret != 0) ESP_LOGE(TAG, "KeyGen %d failed", k);

        metrics->key_generation[k].time_us   = m.time_end - m.time_start;
        metrics->key_generation[k].heap_used  = m.heap_used;
        metrics->key_generation[k].stack_used = m.stack_used;
    }

    // FASE 2: SIGN + VERIFY por tamanho de mensagem
    int num_strings = (NUM_TEST_STRINGS < FAST_MAX_STRINGS) ? NUM_TEST_STRINGS : FAST_MAX_STRINGS;
    size_t sig_size = (size_t)crypto_api.get_signature_size();

    for (int s = 0; s < num_strings; s++) {
        const unsigned char *msg = (const unsigned char *)test_strings[s];
        size_t msg_len = test_string_sizes[s];
        metrics->string_tests[s].string_size = msg_len;

        unsigned char *signature = (unsigned char *)malloc(sig_size);
        if (!signature) {
            ESP_LOGE(TAG, "Sem heap para signature (%zu bytes)", sig_size);
            continue;
        }
        memset(signature, 0, sig_size);
        size_t sig_len = sig_size;

        // SIGN
        for (int i = 0; i < NUM_SIGN_TESTS; i++) {
            sig_len = sig_size;
            start_measurement(&m);
            int ret = crypto_api.sign(msg, msg_len, signature, &sig_len);
            end_measurement(&m);
            if (ret != 0) ESP_LOGE(TAG, "Sign failed: %d", ret);

            if (i == 0) {
                metrics->string_tests[s].first_signature.time_us   = m.time_end - m.time_start;
                metrics->string_tests[s].first_signature.heap_used  = m.heap_used;
                metrics->string_tests[s].first_signature.stack_used = m.stack_used;
            } else {
                metrics->string_tests[s].subsequent_signatures[i - 1].time_us   = m.time_end - m.time_start;
                metrics->string_tests[s].subsequent_signatures[i - 1].heap_used  = m.heap_used;
                metrics->string_tests[s].subsequent_signatures[i - 1].stack_used = m.stack_used;
            }
        }

        // VERIFY
        for (int i = 0; i < NUM_VERIFY_TESTS; i++) {
            start_measurement(&m);
            int ret = crypto_api.verify(msg, msg_len, signature, sig_len);
            end_measurement(&m);
            if (ret != 0) ESP_LOGE(TAG, "Verify failed: %d", ret);

            if (i == 0) {
                metrics->string_tests[s].first_verification.time_us   = m.time_end - m.time_start;
                metrics->string_tests[s].first_verification.heap_used  = m.heap_used;
                metrics->string_tests[s].first_verification.stack_used = m.stack_used;
            } else {
                metrics->string_tests[s].subsequent_verifications[i - 1].time_us   = m.time_end - m.time_start;
                metrics->string_tests[s].subsequent_verifications[i - 1].heap_used  = m.heap_used;
                metrics->string_tests[s].subsequent_verifications[i - 1].stack_used = m.stack_used;
            }
        }

        free(signature);
    }

    crypto_api.close();
}

// ============================================================
// ESTATÍSTICAS
// ============================================================
typedef struct { int64_t min, max, avg, median, std_dev; } TimeStats;

static TimeStats calculate_stats(int64_t *values, int count) {
    TimeStats s = {0};
    if (count == 0) return s;
    s.min = s.max = values[0];
    int64_t sum = 0;
    for (int i = 0; i < count; i++) {
        if (values[i] < s.min) s.min = values[i];
        if (values[i] > s.max) s.max = values[i];
        sum += values[i];
    }
    s.avg = sum / count;
    int64_t var = 0;
    for (int i = 0; i < count; i++) { int64_t d = values[i] - s.avg; var += d * d; }
    s.std_dev = (int64_t)sqrt((double)(var / count));
    s.median  = values[count / 2];
    return s;
}

// ============================================================
// RESULTADOS (texto legível + CSV)
// ============================================================
static void print_all_results() {
    int all_configs = sizeof(pqc_configs) / sizeof(TestConfig);
    int num_configs  = (all_configs < FAST_MAX_CONFIGS) ? all_configs : FAST_MAX_CONFIGS;

    ESP_LOGI(TAG, "\n=======================================================");
    ESP_LOGI(TAG, "     BENCHMARK PQC — RESULTADOS COMPLETOS             ");
    ESP_LOGI(TAG, "=======================================================");

    for (int cfg = 0; cfg < num_configs; cfg++) {
        TestConfig  *config  = &pqc_configs[cfg];
        TestMetrics *metrics = &config->metrics;

        ESP_LOGI(TAG, "\n=======================================================");
        ESP_LOGI(TAG, "Algoritmo: %s", config->name);
        ESP_LOGI(TAG, "=======================================================");

        // Perfil de memória
        ESP_LOGI(TAG, "\n--- ARTEFATOS ---");
        ESP_LOGI(TAG, "  Assinatura:   %zu bytes", metrics->memory_profile.sig_size);
        ESP_LOGI(TAG, "  Chave pública:%zu bytes", metrics->memory_profile.pub_key_size);
        ESP_LOGI(TAG, "  Chave privada:%zu bytes", metrics->memory_profile.priv_key_size);

        ESP_LOGI(TAG, "\n--- PERFIL DE MEMÓRIA ---");
        ESP_LOGI(TAG, "  Heap persistente: %zu bytes", metrics->memory_profile.heap_persistent);
        ESP_LOGI(TAG, "  Stack pico:       %zu bytes", metrics->memory_profile.stack_peak);
        ESP_LOGI(TAG, "  TOTAL:            %zu bytes", metrics->memory_profile.memory_total);
        ESP_LOGI(TAG, "  (Init)  heap: %zu  stack: %zu",
                 metrics->memory_profile.memory_init, metrics->memory_profile.stack_init);
        ESP_LOGI(TAG, "  (KeyGen)heap: %zu  stack: %zu",
                 metrics->memory_profile.memory_keygen, metrics->memory_profile.stack_keygen);
        ESP_LOGI(TAG, "  (Sign)  heap: %zu  stack: %zu",
                 metrics->memory_profile.memory_first_sign, metrics->memory_profile.stack_first_sign);
        ESP_LOGI(TAG, "  (Verify)heap: %zu  stack: %zu",
                 metrics->memory_profile.memory_first_verify, metrics->memory_profile.stack_first_verify);

        // Estatísticas de keygen
        int64_t key_times[NUM_KEY_GENERATIONS];
        for (int i = 0; i < NUM_KEY_GENERATIONS; i++)
            key_times[i] = metrics->key_generation[i].time_us;
        TimeStats ks = calculate_stats(key_times, NUM_KEY_GENERATIONS);
        ESP_LOGI(TAG, "\n--- KEYGEN (avg/min/max/std ms) ---");
        ESP_LOGI(TAG, "  %.2f / %.2f / %.2f / %.2f",
                 ks.avg / 1000.0, ks.min / 1000.0, ks.max / 1000.0, ks.std_dev / 1000.0);

        // CSV
        ESP_LOGI(TAG, "\n--- CSV DATA ---");
        ESP_LOGI(TAG, "Config,Operation,StringSize,Type,Iteration,Time_us,HeapUsed,StackUsed");

        for (int i = 0; i < NUM_KEY_GENERATIONS; i++) {
            ESP_LOGI(TAG, "%s,KeyGen,0,Full,%d,%lld,%zu,%zu",
                     config->name, i,
                     metrics->key_generation[i].time_us,
                     metrics->key_generation[i].heap_used,
                     metrics->key_generation[i].stack_used);
        }

        int num_strings = (NUM_TEST_STRINGS < FAST_MAX_STRINGS) ? NUM_TEST_STRINGS : FAST_MAX_STRINGS;
        for (int s = 0; s < num_strings; s++) {
            ESP_LOGI(TAG, "%s,Sign,%zu,First,0,%lld,%zu,%zu",
                     config->name, metrics->string_tests[s].string_size,
                     metrics->string_tests[s].first_signature.time_us,
                     metrics->string_tests[s].first_signature.heap_used,
                     metrics->string_tests[s].first_signature.stack_used);
            for (int i = 0; i < NUM_SIGN_TESTS - 1; i++) {
                ESP_LOGI(TAG, "%s,Sign,%zu,Subsequent,%d,%lld,%zu,%zu",
                         config->name, metrics->string_tests[s].string_size, i + 1,
                         metrics->string_tests[s].subsequent_signatures[i].time_us,
                         metrics->string_tests[s].subsequent_signatures[i].heap_used,
                         metrics->string_tests[s].subsequent_signatures[i].stack_used);
            }
            ESP_LOGI(TAG, "%s,Verify,%zu,First,0,%lld,%zu,%zu",
                     config->name, metrics->string_tests[s].string_size,
                     metrics->string_tests[s].first_verification.time_us,
                     metrics->string_tests[s].first_verification.heap_used,
                     metrics->string_tests[s].first_verification.stack_used);
            for (int i = 0; i < NUM_VERIFY_TESTS - 1; i++) {
                ESP_LOGI(TAG, "%s,Verify,%zu,Subsequent,%d,%lld,%zu,%zu",
                         config->name, metrics->string_tests[s].string_size, i + 1,
                         metrics->string_tests[s].subsequent_verifications[i].time_us,
                         metrics->string_tests[s].subsequent_verifications[i].heap_used,
                         metrics->string_tests[s].subsequent_verifications[i].stack_used);
            }
        }
    }

    ESP_LOGI(TAG, "\n=======================================================");
    ESP_LOGI(TAG, "             FIM DO BENCHMARK PQC                     ");
    ESP_LOGI(TAG, "=======================================================");
}

// ============================================================
// ORQUESTRAÇÃO
// ============================================================
static void run_pqc_bench() {
    int all_configs = sizeof(pqc_configs) / sizeof(TestConfig);
    int num_configs  = (all_configs < FAST_MAX_CONFIGS) ? all_configs : FAST_MAX_CONFIGS;

#define LED_PIN GPIO_NUM_8
    gpio_set_direction(LED_PIN, GPIO_MODE_OUTPUT);

#ifdef FAST_BENCH
    ESP_LOGI(TAG, "*** FAST_BENCH: %d configs, %d keygens, %d strings ***",
             num_configs, NUM_KEY_GENERATIONS, FAST_MAX_STRINGS);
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

    ESP_LOGI(TAG, "\n>>> FASE 2: PERFORMANCE <<<");
    for (int cfg = 0; cfg < num_configs; cfg++) {
        ESP_LOGI(TAG, "##PROGRESS## fase=2 cfg=%d total=%d name=%s",
                 cfg + 1, num_configs, pqc_configs[cfg].name);
        gpio_set_level(LED_PIN, cfg % 2);
        execute_silent_measurements(&pqc_configs[cfg]);
        vTaskDelay(pdMS_TO_TICKS(100));
    }

    gpio_set_level(LED_PIN, 0);
    vTaskDelay(pdMS_TO_TICKS(1000));
    print_all_results();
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
    ESP_LOGI(TAG, "Iniciando em 5 segundos...");

    vTaskDelay(pdMS_TO_TICKS(5000));
    run_pqc_bench();

    ESP_LOGI(TAG, "\n*** BENCHMARK FINALIZADO ***");
    ESP_LOGI(TAG, "Heap final: %lu bytes", heap_caps_get_free_size(MALLOC_CAP_8BIT));
    while (1) vTaskDelay(pdMS_TO_TICKS(10000));
}
