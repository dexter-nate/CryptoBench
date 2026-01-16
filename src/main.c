// SPDX-License-Identifier: MIT
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <inttypes.h>
#include <stdbool.h>

#include <zephyr/kernel.h>
#include <zephyr/timing/timing.h>

#include <psa/crypto.h>
#include <psa/crypto_extra.h>

/* --- CONFIGURATION --- */

#define BENCHMARK_ITERATIONS 100
#define BENCHMARK_BATCH_SIZE 1

#define PUB_KEY_LEN        65   /* Uncompressed P-256 */
#define SHARED_SECRET_LEN  32

#define APP_SUCCESS 0
#define APP_ERROR  -1

/* --- TIMING MACRO --- */

#define MEASURE_BATCH_AND_STORE(array, index, batch_size, code_block)    \
    do {                                                                 \
        timing_t _start, _end;                                           \
        unsigned int _key;                                               \
        _key = irq_lock();                                               \
        _start = timing_counter_get();                                   \
        for (int _i = 0; _i < (batch_size); _i++) {                      \
            code_block;                                                  \
        }                                                                \
        _end = timing_counter_get();                                     \
        irq_unlock(_key);                                                \
        array[index] = timing_cycles_get(&_start, &_end) / (batch_size); \
    } while (0)

/* --- DATA STRUCTURES --- */

typedef struct {
    uint64_t full_cycle[BENCHMARK_ITERATIONS];
    uint64_t keygen[BENCHMARK_ITERATIONS];
    uint64_t encaps[BENCHMARK_ITERATIONS];
    uint64_t decaps[BENCHMARK_ITERATIONS];
} benchmark_results_t;

typedef struct {
    psa_key_id_t sk_static;
    psa_key_id_t sk_eph;

    uint8_t *public_key;          // static allocation style ML
    uint8_t *secret_key;          // not used but kept for uniformity
    uint8_t *ciphertext;          // optional dummy
    uint8_t *shared_secret_e;
    uint8_t *shared_secret_d;

    size_t pk_len;
    size_t ss_len;
} ecdh_kem_ctx_t;

static benchmark_results_t global_results;

/* --- PSA HELPER FUNCTIONS --- */

static int destroy_key(psa_key_id_t key_id)
{
    if (key_id != 0) {
        psa_destroy_key(key_id);
    }
    return APP_SUCCESS;
}

static int create_ecdh_keypair(psa_key_id_t *key_id)
{
    psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;

    psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_DERIVE | PSA_KEY_USAGE_EXPORT);
    psa_set_key_lifetime(&attr, PSA_KEY_LIFETIME_VOLATILE);
    psa_set_key_algorithm(&attr, PSA_ALG_ECDH);
    psa_set_key_type(&attr, PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1));
    psa_set_key_bits(&attr, 256);

    psa_status_t st = psa_generate_key(&attr, key_id);
    psa_reset_key_attributes(&attr);

    return (st == PSA_SUCCESS) ? APP_SUCCESS : APP_ERROR;
}

static int export_public_key(psa_key_id_t key_id, uint8_t *buf, size_t buf_size, size_t *olen)
{
    psa_status_t st = psa_export_public_key(key_id, buf, buf_size, olen);
    return (st == PSA_SUCCESS) ? APP_SUCCESS : APP_ERROR;
}

static int compute_ecdh(psa_key_id_t key_id,
                        const uint8_t *peer_pk, size_t peer_pk_len,
                        uint8_t *secret, size_t secret_size, size_t *olen)
{
    psa_status_t st = psa_raw_key_agreement(
        PSA_ALG_ECDH,
        key_id,
        peer_pk,
        peer_pk_len,
        secret,
        secret_size,
        olen
    );
    return (st == PSA_SUCCESS) ? APP_SUCCESS : APP_ERROR;
}

/* --- ECDH KEM WRAPPER FUNCTIONS --- */

static int ecdh_exec_keygen(ecdh_kem_ctx_t *ctx)
{
    destroy_key(ctx->sk_static);
    if (create_ecdh_keypair(&ctx->sk_static) != APP_SUCCESS) return APP_ERROR;
    return export_public_key(ctx->sk_static, ctx->public_key, ctx->pk_len, &ctx->pk_len);
}

static int ecdh_exec_encaps(ecdh_kem_ctx_t *ctx)
{
    destroy_key(ctx->sk_eph);
    if (create_ecdh_keypair(&ctx->sk_eph) != APP_SUCCESS) return APP_ERROR;

    // Export ephemeral public key (dummy use of ciphertext for ML-like structure)
    if (export_public_key(ctx->sk_eph, ctx->ciphertext, ctx->pk_len, &ctx->pk_len) != APP_SUCCESS)
        return APP_ERROR;

    return compute_ecdh(ctx->sk_eph, ctx->public_key, ctx->pk_len, ctx->shared_secret_e, ctx->ss_len, &ctx->ss_len);
}

static int ecdh_exec_decaps(ecdh_kem_ctx_t *ctx)
{
    return compute_ecdh(ctx->sk_static, ctx->ciphertext, ctx->pk_len, ctx->shared_secret_d, ctx->ss_len, &ctx->ss_len);
}

/* --- REPORTING FUNCTIONS --- */

static void print_benchmark_results(const char *method_name, const benchmark_results_t *res)
{
    uint32_t freq_mhz = timing_freq_get_mhz();
    printf("\n--- BENCHMARK RESULTS (%s) ---\n", method_name);
    printf("Timer_Freq_MHz: %u\n", freq_mhz);
    printf("Iter;Cycles_Full;NS_Full;Cycles_KeyGen;NS_KeyGen;Cycles_Encaps;NS_Encaps;Cycles_Decaps;NS_Decaps\n");

    for (int i = 0; i < BENCHMARK_ITERATIONS; i++) {
        printf("%d;%" PRIu64 ";%" PRIu64 ";%" PRIu64 ";%" PRIu64 ";%" PRIu64 ";%" PRIu64 ";%" PRIu64 ";%" PRIu64 "\n",
            i,
            res->full_cycle[i], timing_cycles_to_ns(res->full_cycle[i]),
            res->keygen[i],     timing_cycles_to_ns(res->keygen[i]),
            res->encaps[i],     timing_cycles_to_ns(res->encaps[i]),
            res->decaps[i],     timing_cycles_to_ns(res->decaps[i]));
    }
    printf("--- END RESULTS ---\n");
}

/* --- BENCHMARK LOGIC --- */

static int ecdh_kem_benchmark(void)
{
    ecdh_kem_ctx_t ctx = {0};

    // Preallocazione buffer statici (ML-style)
    ctx.pk_len = PUB_KEY_LEN;
    ctx.ss_len = SHARED_SECRET_LEN;
    ctx.public_key = malloc(PUB_KEY_LEN);
    ctx.secret_key = NULL;   // unused
    ctx.ciphertext = malloc(PUB_KEY_LEN);  // dummy buffer
    ctx.shared_secret_e = malloc(SHARED_SECRET_LEN);
    ctx.shared_secret_d = malloc(SHARED_SECRET_LEN);

    if (!ctx.public_key || !ctx.ciphertext || !ctx.shared_secret_e || !ctx.shared_secret_d) {
        printf("ERROR: malloc failed\n");
        return APP_ERROR;
    }

    /* Warm-up */
    for (int i = 0; i < 5; i++) {
        ecdh_exec_keygen(&ctx);
        ecdh_exec_encaps(&ctx);
        ecdh_exec_decaps(&ctx);
    }

    /* Benchmarks */
    timing_start();

    for (int i = 0; i < BENCHMARK_ITERATIONS; i++) {
        MEASURE_BATCH_AND_STORE(global_results.full_cycle, i, 1, {
            ecdh_exec_keygen(&ctx);
            ecdh_exec_encaps(&ctx);
            ecdh_exec_decaps(&ctx);
        });
    }

    for (int i = 0; i < BENCHMARK_ITERATIONS; i++) {
        MEASURE_BATCH_AND_STORE(global_results.keygen, i, 1, {
            ecdh_exec_keygen(&ctx);
        });
    }

    for (int i = 0; i < BENCHMARK_ITERATIONS; i++) {
        ecdh_exec_keygen(&ctx);
        MEASURE_BATCH_AND_STORE(global_results.encaps, i, 1, {
            ecdh_exec_encaps(&ctx);
        });
    }

    for (int i = 0; i < BENCHMARK_ITERATIONS; i++) {
        ecdh_exec_keygen(&ctx);
        ecdh_exec_encaps(&ctx);
        MEASURE_BATCH_AND_STORE(global_results.decaps, i, 1, {
            ecdh_exec_decaps(&ctx);
        });
    }

    timing_stop();

    /* Verification */
    if (memcmp(ctx.shared_secret_e, ctx.shared_secret_d, SHARED_SECRET_LEN) != 0) {
        printf("ERROR: shared secrets mismatch\n");
    } else {
        printf("shared secrets are equal\n");
    }

    print_benchmark_results("ECDH-KEM", &global_results);

    /* Cleanup */
    destroy_key(ctx.sk_static);
    destroy_key(ctx.sk_eph);
    free(ctx.public_key);
    free(ctx.ciphertext);
    free(ctx.shared_secret_e);
    free(ctx.shared_secret_d);

    return APP_SUCCESS;
}

/* --- MAIN --- */

int main(void)
{
    k_thread_priority_set(k_current_get(), K_PRIO_COOP(0));

    if (psa_crypto_init() != PSA_SUCCESS) {
        printf("PSA init failed\n");
        return -1;
    }

    timing_init();
    ecdh_kem_benchmark();

    printf("Test done\n");
    return APP_SUCCESS;
}
