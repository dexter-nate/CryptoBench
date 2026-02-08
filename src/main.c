// SPDX-License-Identifier: MIT
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <inttypes.h>
#include <stdbool.h>

#include <zephyr/kernel.h>
#include <zephyr/sys/util.h>
#include <zephyr/timing/timing.h>

// PSA Crypto (ECDH & SHA-256)
#include <psa/crypto.h>
#include <psa/crypto_extra.h>


/* --- CONFIGURATION --- */

#define _PRINT 1

#if (_PRINT == 1)
    #define BENCHMARK_ITERATIONS 3
#else 
    #define BENCHMARK_ITERATIONS 100
#endif

#define BENCHMARK_BATCH_SIZE 1

#define SECURITY_LEVEL 3

#if SECURITY_LEVEL == 1
    #define ECC_BITS              256 /* P-256: 65 bytes (PK), 32 bytes (SS) */
    #define PSA_HASH_ALG          PSA_ALG_SHA_256
    #define ECDH_PUB_KEY_LEN      65
    #define RAW_SECRET_MAX_LEN    32
    #define SHARED_SECRET_LEN     32

#elif SECURITY_LEVEL == 3
    #define ECC_BITS              384 /* P-384: 97 bytes (PK), 48 bytes (SS) */
    #define PSA_HASH_ALG          PSA_ALG_SHA_384
    #define ECDH_PUB_KEY_LEN      97
    #define RAW_SECRET_MAX_LEN    48
    #define SHARED_SECRET_LEN     48

#elif SECURITY_LEVEL == 5  /* Not supported on nRF9161 */
    #define ECC_BITS              521 /* P-521: 133 bytes (PK), 64 bytes (SS) */
    #define PSA_HASH_ALG          PSA_ALG_SHA_512
    #define ECDH_PUB_KEY_LEN      133
    #define RAW_SECRET_MAX_LEN    64
    #define SHARED_SECRET_LEN     64
#endif


#define APP_SUCCESS 0
#define APP_ERROR  -1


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

    uint8_t *public_key;      
    uint8_t *ciphertext;      
    uint8_t *shared_secret_e; 
    uint8_t *shared_secret_d; 
    
    uint8_t *raw_buf;
    size_t pk_len;
    size_t ss_len;
} ecdh_ctx_t;

static benchmark_results_t global_results;


/* --- MACROS --- */

#define MEASURE_BATCH_AND_STORE(array, index, batch_size, code_block)   \
    do {                                                                \
        timing_t _start, _end;                                          \
        unsigned int _key = 0;                                          \
                                                                        \
        if (!IS_ENABLED(CONFIG_PSA_CRYPTO_DRIVER_CC3XX)) {              \
            _key = irq_lock();                                          \
        }                                                               \
                                                                        \
        _start = timing_counter_get();                                  \
        for (int _i = 0; _i < (batch_size); _i++) {                     \
            code_block;                                                 \
        }                                                               \
        _end = timing_counter_get();                                    \
                                                                        \
        if (!IS_ENABLED(CONFIG_PSA_CRYPTO_DRIVER_CC3XX)) {              \
            irq_unlock(_key);                                           \
        }                                                               \
                                                                        \
        array[index] = timing_cycles_get(&_start, &_end) / (batch_size);\
    } while (0)


/* --- PSA HELPER FUNCTIONS --- */

static int create_ecdh_keypair(psa_key_id_t *key_id) {
    psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_usage_flags(&attr,  PSA_KEY_USAGE_DERIVE | PSA_KEY_USAGE_EXPORT);
    psa_set_key_lifetime(&attr, PSA_KEY_LIFETIME_VOLATILE);
    psa_set_key_algorithm(&attr, PSA_ALG_ECDH);
    psa_set_key_type(&attr, PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1));
    psa_set_key_bits(&attr, ECC_BITS);
    psa_status_t st = psa_generate_key(&attr, key_id);
    psa_reset_key_attributes(&attr);
    return (st == PSA_SUCCESS) ? APP_SUCCESS : APP_ERROR;
}

static inline int kdf_sha256(const uint8_t *in, size_t in_len, uint8_t *out) {
    size_t out_len;
    psa_status_t st = psa_hash_compute(PSA_HASH_ALG, in, in_len, out, SHARED_SECRET_LEN, &out_len);
    return (st == PSA_SUCCESS) ? APP_SUCCESS : APP_ERROR;
}


/* --- REPORTING FUNCTIONS --- */

static void print_hex(const char *label, const uint8_t *buf, size_t len)
{
    printk("%s (%zu bytes): ", label, len);
    for (size_t i = 0; i < len; i++) {
        printk("%02X", buf[i]);
    }
    printk("\n");
}

static void print_memory_results(void)
{
    size_t unused;
    struct k_thread *target_thread = k_current_get();

    printf("\n--- MEMORY RESULTS ---\n");
    if (k_thread_stack_space_get(target_thread, &unused) == 0) {
        size_t stack_total = target_thread->stack_info.size;
        printf("STACK (main thread): Total: %zu B, Peak: %zu B\n", stack_total, stack_total - unused);
    }
    printf("--- END RESULTS ---\n");
}

static void print_benchmark_results(const char *method_name, const benchmark_results_t *res) {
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


/* --- KEM WRAPPER FUNCTIONS --- */

static void exec_keygen(ecdh_ctx_t *ctx, int _print) {
    if (ctx->sk_static != PSA_KEY_ID_NULL) {
        psa_status_t st = psa_destroy_key(ctx->sk_static);
        __ASSERT(st == PSA_SUCCESS, "psa_destroy_key failed");
        ctx->sk_static = PSA_KEY_ID_NULL;
    }
    int ret = create_ecdh_keypair(&ctx->sk_static);
    __ASSERT(ret == APP_SUCCESS, "create_ecdh_keypair failed");
    psa_status_t st = psa_export_public_key(ctx->sk_static, ctx->public_key, ECDH_PUB_KEY_LEN, &ctx->pk_len);
    __ASSERT(st == PSA_SUCCESS, "psa_export_public_key failed");
    if (_print == 1) {
        print_hex("STAT PK", ctx->public_key, ctx->pk_len);
    }
}

static void exec_encaps(ecdh_ctx_t *ctx, int _print) {
    size_t raw_len;
    if (ctx->sk_eph != PSA_KEY_ID_NULL) {
        psa_destroy_key(ctx->sk_eph);
        ctx->sk_eph = PSA_KEY_ID_NULL;
    }
    int ret = create_ecdh_keypair(&ctx->sk_eph);
    __ASSERT(ret == APP_SUCCESS, "create_ecdh_keypair failed");
    psa_status_t st = psa_export_public_key(ctx->sk_eph, ctx->ciphertext, ECDH_PUB_KEY_LEN, &ctx->pk_len);
    __ASSERT(st == PSA_SUCCESS, "psa_export_public_key failed");
    st = psa_raw_key_agreement(PSA_ALG_ECDH, ctx->sk_eph, ctx->public_key, ctx->pk_len, ctx->raw_buf, RAW_SECRET_MAX_LEN, &raw_len);
    __ASSERT(st == PSA_SUCCESS, "psa_raw_key_agreement failed");
    ret = kdf_sha256(ctx->raw_buf, raw_len, ctx->shared_secret_e);
    __ASSERT(ret == APP_SUCCESS, "kdf_sha256 failed");
    if (_print == 1) {
        print_hex(" EPH PK", ctx->ciphertext, ctx->pk_len);
        print_hex("SS (Encaps)", ctx->shared_secret_e, SHARED_SECRET_LEN);
    }
}

static void exec_decaps(ecdh_ctx_t *ctx, int _print) {
    size_t raw_len;
    psa_status_t st = psa_raw_key_agreement(PSA_ALG_ECDH, ctx->sk_static, ctx->ciphertext, ctx->pk_len, ctx->raw_buf, RAW_SECRET_MAX_LEN, &raw_len);
    __ASSERT(st == PSA_SUCCESS, "psa_raw_key_agreement failed");
    int ret = kdf_sha256(ctx->raw_buf, raw_len, ctx->shared_secret_d);
    __ASSERT(ret == APP_SUCCESS, "kdf_sha256 failed");
    if (_print == 1) {
        print_hex("SS (Decaps)", ctx->shared_secret_d, SHARED_SECRET_LEN);
    }
    st = psa_destroy_key(ctx->sk_eph);
    __ASSERT(st == PSA_SUCCESS, "psa_destroy_key failed");
    ctx->sk_eph = PSA_KEY_ID_NULL;
}


/* --- MAIN TEST LOGIC --- */

int main(void) {
    /* Make main thread cooperative */
    k_thread_priority_set(k_current_get(), K_PRIO_COOP(0));
    
    /* 1. Initialization */
    if (psa_crypto_init() != PSA_SUCCESS) return APP_ERROR;
    timing_init();

    ecdh_ctx_t ctx = {
        .sk_static = PSA_KEY_ID_NULL,
        .sk_eph    = PSA_KEY_ID_NULL,
        .public_key = malloc(ECDH_PUB_KEY_LEN),
        .ciphertext = malloc(ECDH_PUB_KEY_LEN),
        .shared_secret_e = malloc(SHARED_SECRET_LEN),
        .shared_secret_d = malloc(SHARED_SECRET_LEN),
        .raw_buf = malloc(RAW_SECRET_MAX_LEN),
        .ss_len = SHARED_SECRET_LEN
    };

    /* 2. Warm-Up (not measured) */
    for (int i = 0; i < 5; i++) {
        exec_keygen(&ctx, _PRINT); exec_encaps(&ctx, _PRINT); exec_decaps(&ctx, _PRINT);
    }

    /* 3. Benchmarks */
    timing_start();

    // Full Cycle
    for (int i = 0; i < BENCHMARK_ITERATIONS; i++) {
        MEASURE_BATCH_AND_STORE(global_results.full_cycle, i, BENCHMARK_BATCH_SIZE, {
            exec_keygen(&ctx, _PRINT); exec_encaps(&ctx, _PRINT); exec_decaps(&ctx, _PRINT);
        });
    }

    // KeyGen Only
    for (int i = 0; i < BENCHMARK_ITERATIONS; i++) {
        MEASURE_BATCH_AND_STORE(global_results.keygen, i, BENCHMARK_BATCH_SIZE, { exec_keygen(&ctx, _PRINT); });
    }

    // Encaps Only
    for (int i = 0; i < BENCHMARK_ITERATIONS; i++) {
        exec_keygen(&ctx, _PRINT);
        MEASURE_BATCH_AND_STORE(global_results.encaps, i, BENCHMARK_BATCH_SIZE, { exec_encaps(&ctx, _PRINT); });
    }

    // Decaps Only
    for (int i = 0; i < BENCHMARK_ITERATIONS; i++) {
        exec_keygen(&ctx, _PRINT); exec_encaps(&ctx, _PRINT);
        MEASURE_BATCH_AND_STORE(global_results.decaps, i, BENCHMARK_BATCH_SIZE, { exec_decaps(&ctx, _PRINT); });
    }

    timing_stop();

    /* 4. Verification */
    printf("================================================================================\n");
    printf("Sample computation for ECKEM-%d\n", ECC_BITS);
    printf("================================================================================\n");

    if (memcmp(ctx.shared_secret_e, ctx.shared_secret_d, SHARED_SECRET_LEN) != 0) {
        fprintf(stderr, "ERROR: shared secrets are not equal\n");
        return APP_ERROR;
    } else {
        printf("shared secrets are equal\n");    
    }

    print_benchmark_results("ECDKEM", &global_results);
    print_memory_results();

    /* 5. Cleanup */    
    psa_destroy_key(ctx.sk_static);
    psa_destroy_key(ctx.sk_eph);

    free(ctx.public_key); free(ctx.ciphertext); 
    free(ctx.shared_secret_e); free(ctx.shared_secret_d); free(ctx.raw_buf);

    printf("Test done\n");
    return APP_SUCCESS;
}