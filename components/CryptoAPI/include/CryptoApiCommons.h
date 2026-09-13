#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "esp_system.h"
#include "esp_timer.h"
#include "esp_log.h"
#include "esp_littlefs.h"
#include "esp_err.h"

#ifndef CRYPTO_API_COMMONS
#define CRYPTO_API_COMMONS

enum Algorithms
{
  ECDSA_BP256R1,
  ECDSA_BP512R1,
  ECDSA_SECP256R1,
  ECDSA_SECP521R1,
  EDDSA_25519,
  EDDSA_448,
  RSA,
  // Generic PQC (backwards compat - maps to smallest/fastest variant)
  SPHINCS_PLUS_SHA2,
  SPHINCS_PLUS_SHAKE,
  ML_DSA,
  FALCON,
  SLH_DSA_SHA2,
  SLH_DSA_SHAKE,
  // ML-DSA (NIST FIPS 204)
  ML_DSA_44,
  ML_DSA_65,
  ML_DSA_87,
  // Falcon (NIST FIPS 206)
  FALCON_512,
  FALCON_1024,
  FALCON_PADDED_512,
  FALCON_PADDED_1024,
  // SPHINCS+ SHA2
  SPHINCS_SHA2_128F,
  SPHINCS_SHA2_128S,
  SPHINCS_SHA2_192F,
  SPHINCS_SHA2_192S,
  SPHINCS_SHA2_256F,
  SPHINCS_SHA2_256S,
  // SPHINCS+ SHAKE
  SPHINCS_SHAKE_128F,
  SPHINCS_SHAKE_128S,
  SPHINCS_SHAKE_192F,
  SPHINCS_SHAKE_192S,
  SPHINCS_SHAKE_256F,
  SPHINCS_SHAKE_256S,
  // SLH-DSA SHA2 (NIST FIPS 205)
  SLH_DSA_SHA2_128F,
  SLH_DSA_SHA2_128S,
  SLH_DSA_SHA2_192F,
  SLH_DSA_SHA2_192S,
  SLH_DSA_SHA2_256F,
  SLH_DSA_SHA2_256S,
  // SLH-DSA SHAKE (NIST FIPS 205)
  SLH_DSA_SHAKE_128F,
  SLH_DSA_SHAKE_128S,
  SLH_DSA_SHAKE_192F,
  SLH_DSA_SHAKE_192S,
  SLH_DSA_SHAKE_256F,
  SLH_DSA_SHAKE_256S,
  // ── 3ª rodada NIST (onramp de assinaturas) — multivariadas ──
  // MAYO (Nível 1: MAYO_1/MAYO_2; Nível 3: MAYO_3; Nível 5: MAYO_5)
  MAYO_1,
  MAYO_2,
  MAYO_3,
  MAYO_5,
  // SNOVA (Nível 1)
  SNOVA_24_5_4,
  SNOVA_25_8_3,
  // UOV — só a variante pkc_skc cabe na RAM do C6 (ver oqsconfig.h)
  UOV_OV_IP_PKC_SKC,
  // ── Hash-based COM ESTADO — NIST SP 800-208 (backend wolfSSL) ──
  // Orçamento FINITO de assinaturas por chave (2^h). H10 = 1024, o que cobre
  // o bench (n_sign x 9 tamanhos) com folga. Ver plan_for() em bench_pqc.cpp.
  LMS_L1_H10_W4,
  XMSS_SHA2_10_256,
};

enum Hashes
{
  MY_SHA_256,
  MY_SHA_512,
  MY_SHA3_256,
  MY_SHAKE_256,
};

class CryptoApiCommons
{
public:
  CryptoApiCommons();
  Algorithms get_chosen_algorithm();
  void set_chosen_algorithm(Algorithms algorithm);
  Hashes get_chosen_hash();
  void set_chosen_hash(Hashes hash);
  void set_shake256_hash_length(size_t length);
  void log_success(const char *msg);
  void log_error(const char *msg);
  void print_elapsed_time(unsigned long start, unsigned long end, const char *label);
  void print_used_memory(unsigned long initial, unsigned long final, const char *label);
  void print_total_cycles(unsigned long initial, unsigned long final, const char *label);
  size_t get_hash_length();

  esp_err_t init_littlefs();
  void close_littlefs();
  void write_file(const char *file_path, const unsigned char *data);
  void write_binary_file(const char *file_path, const unsigned char *data, size_t data_len);
  void read_file(const char *file_path, unsigned char *buffer, size_t buffer_size);
  long get_file_size(const char *file_path);

private:
  Algorithms chosen_algorithm;
  Hashes chosen_hash;
  size_t shake256_hash_length;
  esp_vfs_littlefs_conf_t conf;
  bool littlefs_initialized;
};

#endif