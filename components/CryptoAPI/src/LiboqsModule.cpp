#include "LiboqsModule.h"
#include "esp_log.h"
#include "mbedtls/base64.h"
#include "mbedtls/ctr_drbg.h"
#include "esp_random.h"
#include "oqs/rand.h"
#include <string.h>

static const char *TAG = "LiboqsModule";

// ============================================================
// RNG da liboqs — reprodutibilidade (item T4/seed da dissertação)
//
// Por padrão usamos um CTR_DRBG (mbedTLS) semeado com uma semente FIXA por
// execução: o stream é determinístico e reprodutível run-a-run, mas é semeado
// UMA ÚNICA VEZ e consumido continuamente — nunca reinicializado por operação.
// Isso é essencial: se a semente fosse resetada a cada Sign, todo Sign da mesma
// mensagem/chave seria idêntico (CV=0) e a CAUDA do rejection sampling do
// ML-DSA / da gaussiana do Falcon desapareceria. Semeando uma vez, cada
// operação consome um trecho distinto do stream → a variância é preservada, e
// a execução inteira continua reprodutível (mesma semente ⇒ mesma sequência).
//
// Defina -DLIBOQS_HW_RNG=1 para voltar ao RNG de hardware (esp_fill_random),
// não-determinístico. A semente é configurável por -DPQC_RNG_SEED=<inteiro> e é
// registrada no log pelo bench (##RNG_SEED##) via liboqs_rng_seed_value().
// ============================================================
#ifndef PQC_RNG_SEED
#define PQC_RNG_SEED 20260623u
#endif

static uint32_t g_pqc_rng_seed = (uint32_t)PQC_RNG_SEED;

#ifndef LIBOQS_HW_RNG
static mbedtls_ctr_drbg_context g_drbg;
static uint32_t g_lcg_state;
static bool g_drbg_ready = false;

// Fonte de "entropia" determinística (LCG) usada APENAS para semear o CTR_DRBG.
// O CTR_DRBG (AES-CTR) faz o whitening → o stream entregue à liboqs é
// estatisticamente uniforme, como o RNG de HW, porém reprodutível.
static int pqc_fixed_entropy(void *ctx, unsigned char *buf, size_t len)
{
    uint32_t *st = (uint32_t *)ctx;
    for (size_t i = 0; i < len; i++) {
        *st = (*st) * 1664525u + 1013904223u;
        buf[i] = (unsigned char)((*st) >> 24);
    }
    return 0;
}

static void pqc_drbg_init()
{
    g_lcg_state = g_pqc_rng_seed;
    mbedtls_ctr_drbg_init(&g_drbg);
    const unsigned char pers[] = "ESP32C6-PQC-TCC";
    mbedtls_ctr_drbg_seed(&g_drbg, pqc_fixed_entropy, &g_lcg_state, pers, sizeof(pers) - 1);
    g_drbg_ready = true;
}
#endif

static void oqs_esp32_randombytes(uint8_t *random_array, size_t bytes_to_read)
{
#ifdef LIBOQS_HW_RNG
    esp_fill_random(random_array, bytes_to_read);
#else
    if (!g_drbg_ready) pqc_drbg_init();   // semeia UMA vez por execução
    mbedtls_ctr_drbg_random(&g_drbg, random_array, bytes_to_read);
#endif
}

// Acessores para o bench registrar a configuração de RNG no log.
unsigned long liboqs_rng_seed_value(void) { return (unsigned long)g_pqc_rng_seed; }
const char *liboqs_rng_mode(void)
{
#ifdef LIBOQS_HW_RNG
    return "HW_esp_fill_random_nondeterministic";
#else
    return "CTR_DRBG_seeded_deterministic";
#endif
}

LiboqsModule::LiboqsModule(CryptoApiCommons &commons) : commons(commons), sig_ctx(nullptr), public_key(nullptr), secret_key(nullptr)
{
}

LiboqsModule::~LiboqsModule()
{
    close();
}

int LiboqsModule::init(Algorithms algorithm, Hashes hash, size_t length_of_shake256)
{
    const char *alg_name = nullptr;
    switch (algorithm)
    {
    // Backwards-compat generics (maps to smallest/fastest variant)
    case SPHINCS_PLUS_SHA2:
    case SPHINCS_SHA2_128F:
        alg_name = OQS_SIG_alg_sphincs_sha2_128f_simple;
        break;
    case SPHINCS_PLUS_SHAKE:
    case SPHINCS_SHAKE_128F:
        alg_name = OQS_SIG_alg_sphincs_shake_128f_simple;
        break;
    case ML_DSA:
    case ML_DSA_44:
        alg_name = OQS_SIG_alg_ml_dsa_44;
        break;
    case FALCON:
    case FALCON_512:
        alg_name = OQS_SIG_alg_falcon_512;
        break;
    case SLH_DSA_SHA2:
    case SLH_DSA_SHA2_128F:
        alg_name = OQS_SIG_alg_slh_dsa_pure_sha2_128f;
        break;
    case SLH_DSA_SHAKE:
    case SLH_DSA_SHAKE_128F:
        alg_name = OQS_SIG_alg_slh_dsa_pure_shake_128f;
        break;
    // ML-DSA variants
    case ML_DSA_65:
        alg_name = OQS_SIG_alg_ml_dsa_65;
        break;
    case ML_DSA_87:
        alg_name = OQS_SIG_alg_ml_dsa_87;
        break;
    // Falcon variants
    case FALCON_1024:
        alg_name = OQS_SIG_alg_falcon_1024;
        break;
    case FALCON_PADDED_512:
        alg_name = OQS_SIG_alg_falcon_padded_512;
        break;
    case FALCON_PADDED_1024:
        alg_name = OQS_SIG_alg_falcon_padded_1024;
        break;
    // SPHINCS+ SHA2 variants
    case SPHINCS_SHA2_128S:
        alg_name = OQS_SIG_alg_sphincs_sha2_128s_simple;
        break;
    case SPHINCS_SHA2_192F:
        alg_name = OQS_SIG_alg_sphincs_sha2_192f_simple;
        break;
    case SPHINCS_SHA2_192S:
        alg_name = OQS_SIG_alg_sphincs_sha2_192s_simple;
        break;
    case SPHINCS_SHA2_256F:
        alg_name = OQS_SIG_alg_sphincs_sha2_256f_simple;
        break;
    case SPHINCS_SHA2_256S:
        alg_name = OQS_SIG_alg_sphincs_sha2_256s_simple;
        break;
    // SPHINCS+ SHAKE variants
    case SPHINCS_SHAKE_128S:
        alg_name = OQS_SIG_alg_sphincs_shake_128s_simple;
        break;
    case SPHINCS_SHAKE_192F:
        alg_name = OQS_SIG_alg_sphincs_shake_192f_simple;
        break;
    case SPHINCS_SHAKE_192S:
        alg_name = OQS_SIG_alg_sphincs_shake_192s_simple;
        break;
    case SPHINCS_SHAKE_256F:
        alg_name = OQS_SIG_alg_sphincs_shake_256f_simple;
        break;
    case SPHINCS_SHAKE_256S:
        alg_name = OQS_SIG_alg_sphincs_shake_256s_simple;
        break;
    // SLH-DSA SHA2 variants
    case SLH_DSA_SHA2_128S:
        alg_name = OQS_SIG_alg_slh_dsa_pure_sha2_128s;
        break;
    case SLH_DSA_SHA2_192F:
        alg_name = OQS_SIG_alg_slh_dsa_pure_sha2_192f;
        break;
    case SLH_DSA_SHA2_192S:
        alg_name = OQS_SIG_alg_slh_dsa_pure_sha2_192s;
        break;
    case SLH_DSA_SHA2_256F:
        alg_name = OQS_SIG_alg_slh_dsa_pure_sha2_256f;
        break;
    case SLH_DSA_SHA2_256S:
        alg_name = OQS_SIG_alg_slh_dsa_pure_sha2_256s;
        break;
    // SLH-DSA SHAKE variants
    case SLH_DSA_SHAKE_128S:
        alg_name = OQS_SIG_alg_slh_dsa_pure_shake_128s;
        break;
    case SLH_DSA_SHAKE_192F:
        alg_name = OQS_SIG_alg_slh_dsa_pure_shake_192f;
        break;
    case SLH_DSA_SHAKE_192S:
        alg_name = OQS_SIG_alg_slh_dsa_pure_shake_192s;
        break;
    case SLH_DSA_SHAKE_256F:
        alg_name = OQS_SIG_alg_slh_dsa_pure_shake_256f;
        break;
    case SLH_DSA_SHAKE_256S:
        alg_name = OQS_SIG_alg_slh_dsa_pure_shake_256s;
        break;

    // ── 3ª rodada NIST — multivariadas ──
    case MAYO_1:
        alg_name = OQS_SIG_alg_mayo_1;
        break;
    case MAYO_2:
        alg_name = OQS_SIG_alg_mayo_2;
        break;
    case MAYO_3:
        alg_name = OQS_SIG_alg_mayo_3;
        break;
    case MAYO_5:
        alg_name = OQS_SIG_alg_mayo_5;
        break;
    case SNOVA_24_5_4:
        alg_name = OQS_SIG_alg_snova_SNOVA_24_5_4;
        break;
    case SNOVA_25_8_3:
        alg_name = OQS_SIG_alg_snova_SNOVA_25_8_3;
        break;
    case UOV_OV_IP_PKC_SKC:
        alg_name = OQS_SIG_alg_uov_ov_Ip_pkc_skc;
        break;

    default:
        ESP_LOGE(TAG, "Unknown algorithm for Liboqs");
        return -1;
    }

    if (!OQS_SIG_alg_is_enabled(alg_name))
    {
        ESP_LOGE(TAG, "Algorithm %s is not enabled in liboqs", alg_name);
        return -1;
    }

    sig_ctx = OQS_SIG_new(alg_name);
    if (sig_ctx == nullptr)
    {
        ESP_LOGE(TAG, "Failed to create OQS_SIG object for %s", alg_name);
        return -1;
    }

    // Registra o RNG customizado (CTR_DRBG determinístico por default;
    // RNG de HW com -DLIBOQS_HW_RNG=1 — ver bloco no topo deste arquivo).
    OQS_randombytes_custom_algorithm(oqs_esp32_randombytes);

    commons.set_chosen_algorithm(algorithm);
    commons.set_chosen_hash(hash);

    // ESP_LOGD: init() roda dentro da janela cronometrada de KeyGen do bench —
    // um ESP_LOGI aqui (~5 ms de UART) inflaria todas as medições de KeyGen PQC.
    ESP_LOGD(TAG, "Initialized liboqs with %s", alg_name);
    return 0;
}

int LiboqsModule::get_signature_size()
{
    if (sig_ctx)
    {
        return sig_ctx->length_signature;
    }
    return 0;
}

int LiboqsModule::gen_rsa_keys(unsigned int rsa_key_size, int rsa_exponent)
{
    return -1; // Not RSA
}

int LiboqsModule::gen_keys()
{
    if (!sig_ctx) return -1;

    if (public_key) { free(public_key); public_key = nullptr; }
    if (secret_key) { free(secret_key); secret_key = nullptr; }

    public_key = (unsigned char *)malloc(sig_ctx->length_public_key);
    secret_key = (unsigned char *)malloc(sig_ctx->length_secret_key);
    if (!public_key || !secret_key)
    {
        ESP_LOGE(TAG, "Sem heap para chaves (pub=%zu sec=%zu)",
                 sig_ctx->length_public_key, sig_ctx->length_secret_key);
        goto fail;
    }

    if (OQS_SIG_keypair(sig_ctx, public_key, secret_key) != OQS_SUCCESS)
    {
        ESP_LOGE(TAG, "OQS_SIG_keypair failed");
        goto fail;
    }
    return 0;

fail:
    // Zera os ponteiros para que sign()/verify() (que checam !secret_key /
    // !public_key) recusem operar com chave-lixo após uma falha de keygen.
    if (public_key) { free(public_key); public_key = nullptr; }
    if (secret_key) { free(secret_key); secret_key = nullptr; }
    return -1;
}

int LiboqsModule::sign(const unsigned char *message, size_t message_length, unsigned char *signature, size_t *signature_length)
{
    if (!sig_ctx || !secret_key) return -1;

    unsigned long start_time = esp_timer_get_time() / 1000;

    OQS_STATUS status = OQS_SIG_sign(sig_ctx, signature, signature_length, message, message_length, secret_key);

    unsigned long end_time = esp_timer_get_time() / 1000;
    // commons.print_elapsed_time(start_time, end_time, "liboqs_sign");

    if (status != OQS_SUCCESS)
    {
        ESP_LOGE(TAG, "OQS_SIG_sign failed");
        return -1;
    }
    
    return 0;
}

int LiboqsModule::verify(const unsigned char *message, size_t message_length, unsigned char *signature, size_t signature_length)
{
    if (!sig_ctx || !public_key) return -1;

    unsigned long start_time = esp_timer_get_time() / 1000;

    OQS_STATUS status = OQS_SIG_verify(sig_ctx, message, message_length, signature, signature_length, public_key);

    unsigned long end_time = esp_timer_get_time() / 1000;
    // commons.print_elapsed_time(start_time, end_time, "liboqs_verify");

    if (status != OQS_SUCCESS)
    {
        ESP_LOGE(TAG, "OQS_SIG_verify failed");
        return -1;
    }

    return 0;
}

void LiboqsModule::close()
{
    if (sig_ctx)
    {
        OQS_SIG_free(sig_ctx);
        sig_ctx = nullptr;
    }
    if (public_key)
    {
        free(public_key);
        public_key = nullptr;
    }
    if (secret_key)
    {
        free(secret_key);
        secret_key = nullptr;
    }
}

size_t LiboqsModule::get_public_key_size()
{
    if (sig_ctx) return sig_ctx->length_public_key;
    return 0;
}

size_t LiboqsModule::get_private_key_size()
{
    if (sig_ctx) return sig_ctx->length_secret_key;
    return 0;
}

// PEM helpers
int LiboqsModule::key_to_pem(const unsigned char *key, size_t key_len, unsigned char *pem_buf, const char *label)
{
    size_t dlen = 0;
    size_t olen = 0;
    
    size_t base64_len = (key_len * 4 / 3) + 4;
    unsigned char *base64_out = (unsigned char*)malloc(base64_len + 10);
    
    int ret = mbedtls_base64_encode(base64_out, base64_len + 10, &olen, key, key_len);
    if (ret != 0) {
        free(base64_out);
        return ret;
    }

    int offset = sprintf((char*)pem_buf, "-----BEGIN %s-----\n", label);
    
    for(size_t i=0; i<olen; i+=64) {
        size_t chunk = (olen - i > 64) ? 64 : (olen - i);
        memcpy(pem_buf + offset, base64_out + i, chunk);
        offset += chunk;
        pem_buf[offset++] = '\n';
    }
    
    offset += sprintf((char*)pem_buf + offset, "-----END %s-----\n", label);
    
    free(base64_out);
    return 0;
}


size_t LiboqsModule::get_public_key_pem_size()
{
    if (!sig_ctx) return 0;
    return (sig_ctx->length_public_key * 2) + 100;
}

int LiboqsModule::get_public_key_pem(unsigned char *public_key_pem)
{
    if (!sig_ctx || !public_key) return -1;
    return key_to_pem(public_key, sig_ctx->length_public_key, public_key_pem, "PUBLIC KEY");
}

void LiboqsModule::save_private_key(const char *file_path, unsigned char *private_key_buf, size_t private_key_size)
{
    if (!sig_ctx || !secret_key) return;
    key_to_pem(this->secret_key, this->get_private_key_size(), private_key_buf, "PRIVATE KEY");
}

void LiboqsModule::save_public_key(const char *file_path, unsigned char *public_key_buf, size_t public_key_size)
{
    if (!sig_ctx || !public_key) return;
    key_to_pem(this->public_key, this->get_public_key_size(), public_key_buf, "PUBLIC KEY");
}

void LiboqsModule::save_signature(const char *file_path, const unsigned char *signature, size_t sig_len)
{
    commons.write_binary_file(file_path, signature, sig_len);
}

void LiboqsModule::load_file(const char *file_path, unsigned char *buffer, size_t buffer_size)
{
    commons.read_file(file_path, buffer, buffer_size);
}

