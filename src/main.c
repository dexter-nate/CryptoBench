// SPDX-License-Identifier: MIT
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <inttypes.h>
#include <stdbool.h>

#include <zephyr/kernel.h>
#include <zephyr/sys/util.h>
#include <zephyr/timing/timing.h>

// PSA Crypto (ECKEM)
#include <psa/crypto.h>
#include <psa/crypto_extra.h>


/* --- CONFIGURATION --- */

#define BENCHMARK_ITERATIONS  1000
#define WARMUP_ITERATIONS     50

#define SECURITY_LEVEL 1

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

#elif SECURITY_LEVEL == 5 /* Not supported on nRF9161 */
    #define ECC_BITS              521 /* P-521: 133 bytes (PK), 64 bytes (SS) */
    #define PSA_HASH_ALG          PSA_ALG_SHA_512
    #define ECDH_PUB_KEY_LEN      133
    #define RAW_SECRET_MAX_LEN    66
    #define SHARED_SECRET_LEN     64
#endif

#define APP_SUCCESS  0
#define APP_ERROR   -1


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

#define STORE_CYCLES(array, index, cycles) \
    do { (array)[(index)] = (cycles); } while (0)


/* --- PSA HELPERS FUNCTIONS --- */

static inline void safe_destroy(psa_key_id_t *id) {
    if (*id != PSA_KEY_ID_NULL) { psa_destroy_key(*id); *id = PSA_KEY_ID_NULL; }
}

static uint64_t create_ecdh_keypair(psa_key_id_t *key_id) {
    timing_t t_start, t_end;
    uint64_t cycles = 0;

    psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_DERIVE | PSA_KEY_USAGE_EXPORT);
    psa_set_key_lifetime(&attr, PSA_KEY_LIFETIME_VOLATILE);
    psa_set_key_algorithm(&attr, PSA_ALG_ECDH);
    psa_set_key_type(&attr, PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1));
    psa_set_key_bits(&attr, ECC_BITS);
    
    t_start = timing_counter_get();
    psa_status_t st = psa_generate_key(&attr, key_id);
    t_end = timing_counter_get();
    cycles += timing_cycles_get(&t_start, &t_end);
    __ASSERT(st == PSA_SUCCESS, "create_ecdh_keypair failed");

    psa_reset_key_attributes(&attr);

    return cycles;
}

static inline uint64_t kdf_sha(const uint8_t *in, size_t in_len, uint8_t *out) {
    timing_t t_start, t_end;
    uint64_t cycles = 0;

    size_t out_len;
    
    t_start = timing_counter_get();
    psa_status_t st = psa_hash_compute(PSA_HASH_ALG, in, in_len, out, SHARED_SECRET_LEN, &out_len);
    t_end = timing_counter_get();
    cycles += timing_cycles_get(&t_start, &t_end);
    __ASSERT(st == PSA_SUCCESS, "kdf_sha failed");

    return cycles;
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

static uint64_t exec_keygen(ecdh_ctx_t *ctx)
{
    uint64_t cycles = 0;

    safe_destroy(&ctx->sk_static);

    cycles += create_ecdh_keypair(&ctx->sk_static);

    psa_status_t st = psa_export_public_key(ctx->sk_static, ctx->public_key, ECDH_PUB_KEY_LEN, &ctx->pk_len);
    __ASSERT(st == PSA_SUCCESS, "psa_export_public_key failed");
    // print_hex("STAT PK", ctx->public_key, ctx->pk_len);

    return cycles;
}

static uint64_t exec_encaps(ecdh_ctx_t *ctx)
{
    timing_t t_start, t_end;
    uint64_t cycles = 0;

    safe_destroy(&ctx->sk_eph);
    size_t raw_len;

    cycles += create_ecdh_keypair(&ctx->sk_eph);

    psa_status_t st = psa_export_public_key(ctx->sk_eph, ctx->ciphertext, ECDH_PUB_KEY_LEN, &ctx->pk_len);
    __ASSERT(st == PSA_SUCCESS, "psa_export_public_key(eph) failed");

    t_start = timing_counter_get();
    st = psa_raw_key_agreement(PSA_ALG_ECDH, ctx->sk_eph, ctx->public_key, ctx->pk_len, ctx->raw_buf, RAW_SECRET_MAX_LEN, &raw_len);
    t_end = timing_counter_get();
    cycles += timing_cycles_get(&t_start, &t_end);

    __ASSERT(st == PSA_SUCCESS, "psa_raw_key_agreement(encaps) failed");

    cycles += kdf_sha(ctx->raw_buf, raw_len, ctx->shared_secret_e);

    // print_hex("EPH PK", ctx->ciphertext, ctx->pk_len);
    // print_hex("SS (Encaps)", ctx->shared_secret_e, SHARED_SECRET_LEN);

    return cycles;
}

static uint64_t exec_decaps(ecdh_ctx_t *ctx)
{
    timing_t t_start, t_end;
    uint64_t cycles = 0;

    size_t raw_len;
    
    t_start = timing_counter_get();
    psa_status_t st = psa_raw_key_agreement(PSA_ALG_ECDH, ctx->sk_static, ctx->ciphertext, ctx->pk_len, ctx->raw_buf, RAW_SECRET_MAX_LEN, &raw_len);
    t_end = timing_counter_get();
    cycles += timing_cycles_get(&t_start, &t_end);

    __ASSERT(st == PSA_SUCCESS, "psa_raw_key_agreement(decaps) failed");

    cycles += kdf_sha(ctx->raw_buf, raw_len, ctx->shared_secret_d);

    // print_hex("SS (Decaps)", ctx->shared_secret_d, SHARED_SECRET_LEN);

    return cycles;
}


/* --- MAIN TEST LOGIC --- */

int main(void)
{
    /* Make main thread cooperative — same as ML-KEM benchmark */
    k_thread_priority_set(k_current_get(), K_PRIO_COOP(0));

    /* 1. Initialization */
    if (psa_crypto_init() != PSA_SUCCESS) {
        fprintf(stderr, "ERROR: psa_crypto_init failed\n");
        return APP_ERROR;
    }
    timing_init();

    ecdh_ctx_t ctx = {
        .sk_static       = PSA_KEY_ID_NULL,
        .sk_eph          = PSA_KEY_ID_NULL,
        .public_key      = malloc(ECDH_PUB_KEY_LEN),
        .ciphertext      = malloc(ECDH_PUB_KEY_LEN),
        .shared_secret_e = malloc(SHARED_SECRET_LEN),
        .shared_secret_d = malloc(SHARED_SECRET_LEN),
        .raw_buf         = malloc(RAW_SECRET_MAX_LEN),
        .ss_len          = SHARED_SECRET_LEN,
    };

    if (!ctx.public_key || !ctx.ciphertext || !ctx.shared_secret_e || !ctx.shared_secret_d || !ctx.raw_buf) {
        fprintf(stderr, "ERROR: malloc failed\n");
        return APP_ERROR;
    }

    /* 2. Warm-Up (not measured) */
    for (int i = 0; i < WARMUP_ITERATIONS; i++) {
        /* full cycle with lifecycle outside timing */
        exec_keygen(&ctx);
        exec_encaps(&ctx);
        exec_decaps(&ctx);
    }

    /* 3. Benchmarks */
    timing_start();

    // Full Cycle
    for (int i = 0; i < BENCHMARK_ITERATIONS; i++) {
        uint64_t c_kg = exec_keygen(&ctx);
        uint64_t c_en = exec_encaps(&ctx);
        uint64_t c_de = exec_decaps(&ctx);
        STORE_CYCLES(global_results.full_cycle, i, c_kg + c_en + c_de);
    }


    // KeyGen Only
    for (int i = 0; i < BENCHMARK_ITERATIONS; i++) {
        STORE_CYCLES(global_results.keygen, i, exec_keygen(&ctx));
    }

    // Encaps Only
    exec_keygen(&ctx);
    for (int i = 0; i < BENCHMARK_ITERATIONS; i++) {
        STORE_CYCLES(global_results.encaps, i, exec_encaps(&ctx));
    }


    // Decaps Only
    exec_keygen(&ctx);
    exec_encaps(&ctx);
    for (int i = 0; i < BENCHMARK_ITERATIONS; i++) {
        STORE_CYCLES(global_results.decaps, i, exec_decaps(&ctx));
    }

    timing_stop();

    /* 4. Verification */
    printf("================================================================================\n");
    printf("Sample computation for ECKEM-%d\n", ECC_BITS);
    printf("================================================================================\n");

    // Positive Test
    if (memcmp(ctx.shared_secret_e, ctx.shared_secret_d, SHARED_SECRET_LEN) != 0) {
        fprintf(stderr, "ERROR: shared secrets do not match\n");
        return APP_ERROR;
    }

    // Negative Test (Invalid CipherText)    
    uint8_t corrupted_ct[ECDH_PUB_KEY_LEN];
    memcpy(corrupted_ct, ctx.ciphertext, ECDH_PUB_KEY_LEN);
    corrupted_ct[ECDH_PUB_KEY_LEN / 2] ^= 0xFF;  /* corrupt mid-point */
    size_t raw_len;
    
    psa_status_t nst = psa_raw_key_agreement(PSA_ALG_ECDH, ctx.sk_static, corrupted_ct, ECDH_PUB_KEY_LEN, ctx.raw_buf, RAW_SECRET_MAX_LEN, &raw_len);
    if (nst == PSA_SUCCESS) {
        uint8_t bad_ss[SHARED_SECRET_LEN];
        kdf_sha(ctx.raw_buf, raw_len, bad_ss);
        if (memcmp(bad_ss, ctx.shared_secret_e, SHARED_SECRET_LEN) == 0) {
            fprintf(stderr, "ERROR: EC_KEM_decaps succeeded on wrong input\n");
            return APP_ERROR;
        }
    }

    /* 5. Reporting */
    print_benchmark_results("ECKEM", &global_results);
    print_memory_results();

    /* 6. Safe Cleanup */
    safe_destroy(&ctx.sk_static);
    safe_destroy(&ctx.sk_eph);
    
    free(ctx.public_key);
    free(ctx.ciphertext);
    free(ctx.shared_secret_e);
    free(ctx.shared_secret_d);
    free(ctx.raw_buf);

    printf("Test done\n");
    return APP_SUCCESS;
}