// SPDX-License-Identifier: MIT
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <inttypes.h>
#include <stdbool.h>

#include <zephyr/kernel.h>
#include <zephyr/sys/util.h>

// PSA Crypto (ECDSA)
#include <psa/crypto.h>
#include <psa/crypto_extra.h>


/* --- CONFIGURATION --- */

#define BENCHMARK_ITERATIONS  1
#define SLEEP_MS_INTER_OPS 5000
#define WARMUP_ITERATIONS  50

#define MESSAGE_LEN  100

#define SECURITY_LEVEL 1

#if SECURITY_LEVEL == 1
    #define ECC_BITS          256 /* P-256: 65 bytes (PK), 32 bytes (H) */
    #define PSA_HASH_ALG      PSA_ALG_SHA_256
    #define ECDSA_PUB_KEY_LEN 65
    #define ECDSA_SIG_LEN     64
    #define HASH_LEN          32

#elif SECURITY_LEVEL == 3
    #define ECC_BITS          384 /* P-384: 97 bytes (PK), 48 bytes (H) */
    #define PSA_HASH_ALG      PSA_ALG_SHA_384
    #define ECDSA_PUB_KEY_LEN 97
    #define ECDSA_SIG_LEN     96
    #define HASH_LEN          48

#elif SECURITY_LEVEL == 5 /* Not supported on nRF9161 */
    #define ECC_BITS          521 /* P-512: 133 bytes (PK), 64 bytes (H) */
    #define PSA_HASH_ALG      PSA_ALG_SHA_512
    #define ECDSA_PUB_KEY_LEN 133
    #define ECDSA_SIG_LEN     132
    #define HASH_LEN          64
#endif

#define APP_SUCCESS  0
#define APP_ERROR   -1


/* --- DATA STRUCTURES --- */

typedef struct {
    psa_key_id_t sk;        
    psa_key_id_t pk;

    uint8_t *public_key;    
    uint8_t *signature;
    uint8_t *message;

    size_t pk_len;
    size_t sig_len;
} ecdsa_ctx_t;


/* --- PSA HELPER FUNCTIONS --- */

static inline void safe_destroy(psa_key_id_t *id) {
    if (*id != PSA_KEY_ID_NULL) {
        psa_destroy_key(*id);
        *id = PSA_KEY_ID_NULL;
    }
}

static inline void safe_destroy_pair(ecdsa_ctx_t *ctx) {
    safe_destroy(&ctx->sk);
    safe_destroy(&ctx->pk);
}

static int create_ecdsa_keypair(psa_key_id_t *key_id)
{
    psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_SIGN_MESSAGE | PSA_KEY_USAGE_EXPORT);
    psa_set_key_lifetime(&attr, PSA_KEY_LIFETIME_VOLATILE);
    psa_set_key_algorithm(&attr, PSA_ALG_ECDSA(PSA_HASH_ALG));
    psa_set_key_type(&attr, PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1));
    psa_set_key_bits(&attr, ECC_BITS);
    psa_status_t st = psa_generate_key(&attr, key_id);
    psa_reset_key_attributes(&attr);
    return (st == PSA_SUCCESS) ? APP_SUCCESS : APP_ERROR;
}

static int import_pub_key(ecdsa_ctx_t *ctx)
{
    psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_VERIFY_MESSAGE);
    psa_set_key_lifetime(&attr, PSA_KEY_LIFETIME_VOLATILE);
    psa_set_key_algorithm(&attr, PSA_ALG_ECDSA(PSA_HASH_ALG));
    psa_set_key_type(&attr, PSA_KEY_TYPE_ECC_PUBLIC_KEY(PSA_ECC_FAMILY_SECP_R1));
    psa_set_key_bits(&attr, ECC_BITS);
    psa_status_t st = psa_import_key(&attr, ctx->public_key, ctx->pk_len, &ctx->pk);
    psa_reset_key_attributes(&attr);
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

/* --- DSA WRAPPER FUNCTIONS --- */

static void exec_keygen(ecdsa_ctx_t *ctx)
{
    safe_destroy_pair(ctx);
    int ret = create_ecdsa_keypair(&ctx->sk);
    __ASSERT(ret == APP_SUCCESS, "create_ecdsa_keypair failed");
    psa_status_t st = psa_export_public_key(ctx->sk, ctx->public_key, ECDSA_PUB_KEY_LEN, &ctx->pk_len);
    __ASSERT(st == PSA_SUCCESS, "psa_export_public_key failed");
    ret = import_pub_key(ctx);
    __ASSERT(ret == APP_SUCCESS, "import_pub_key failed");
    // print_hex("PK", ctx->public_key, ctx->pk_len);
}

static void exec_sign(ecdsa_ctx_t *ctx)
{
    psa_status_t st = psa_sign_message(ctx->sk, PSA_ALG_ECDSA(PSA_HASH_ALG), ctx->message, MESSAGE_LEN, ctx->signature, ECDSA_SIG_LEN, &ctx->sig_len);
    __ASSERT(st == PSA_SUCCESS, "psa_sign_message failed");
    // print_hex("S", ctx->signature, ctx->sig_len);
}


static void exec_verify(ecdsa_ctx_t *ctx)
{
    psa_status_t st = psa_verify_message(ctx->pk, PSA_ALG_ECDSA(PSA_HASH_ALG), ctx->message, MESSAGE_LEN, ctx->signature, ctx->sig_len);
    __ASSERT(st == PSA_SUCCESS, "psa_verify_message failed");
}


/* --- MAIN TEST LOGIC --- */

int main(void)
{
    /* Make main thread cooperative */
    k_thread_priority_set(k_current_get(), K_PRIO_COOP(0));

    /* 1. Initialization */
    if (psa_crypto_init() != PSA_SUCCESS) {
        fprintf(stderr, "ERROR: psa_crypto_init failed\n");
        return APP_ERROR;
    }

    ecdsa_ctx_t ctx = {
        .sk         = PSA_KEY_ID_NULL,
        .pk         = PSA_KEY_ID_NULL,
        .public_key = malloc(ECDSA_PUB_KEY_LEN),
        .signature  = malloc(ECDSA_SIG_LEN),
        .message    = malloc(MESSAGE_LEN),
        .pk_len     = ECDSA_PUB_KEY_LEN,
        .sig_len    = ECDSA_SIG_LEN,
    };

    if (!ctx.public_key || !ctx.signature || !ctx.message) {
        fprintf(stderr, "ERROR: malloc failed\n");
        return APP_ERROR;
    }

    if (psa_generate_random(ctx.message, MESSAGE_LEN) != PSA_SUCCESS) {
        fprintf(stderr, "ERROR: psa_generate_random(message) failed\n");
        return APP_ERROR;
    }

    /* 2. Warm-Up (not measured) */    
    for (int i = 0; i < WARMUP_ITERATIONS; i++) {
        exec_keygen(&ctx);
        exec_sign(&ctx);
        exec_verify(&ctx);
    }

    /* 3. Benchmarks */

    k_msleep(SLEEP_MS_INTER_OPS*1);

    // Full Cycle
    for (int i = 0; i < BENCHMARK_ITERATIONS; i++) {
        exec_keygen(&ctx);
        exec_sign(&ctx);
        exec_verify(&ctx);
    }

    k_msleep(SLEEP_MS_INTER_OPS*2);

    // KeyGen Only    
    for (int i = 0; i < BENCHMARK_ITERATIONS; i++) {
        exec_keygen(&ctx);
    }

    k_msleep(SLEEP_MS_INTER_OPS*3);

    // Sign Only
    exec_keygen(&ctx);
    for (int i = 0; i < BENCHMARK_ITERATIONS; i++) {
        exec_sign(&ctx);
    }

    k_msleep(SLEEP_MS_INTER_OPS*4);

    // Verify Only
    exec_keygen(&ctx);
    exec_sign(&ctx);
    for (int i = 0; i < BENCHMARK_ITERATIONS; i++) {
        exec_verify(&ctx);
    }

    k_msleep(SLEEP_MS_INTER_OPS*5);
    
    /* 4. Verification */
    printf("================================================================================\n");
    printf("Sample computation for ECDSA-%d\n", ECC_BITS);    
    printf("================================================================================\n");

    // Positive Test
    psa_status_t vst = psa_verify_message(ctx.pk, PSA_ALG_ECDSA(PSA_HASH_ALG), ctx.message, MESSAGE_LEN, ctx.signature, ctx.sig_len);
    if (vst != PSA_SUCCESS) {
        fprintf(stderr, "ERROR: signatures do not match\n");        
        return APP_ERROR;
    }

    // Negative Test (Invalid Signature)
    uint8_t corrupted_sig[ECDSA_SIG_LEN];
    memcpy(corrupted_sig, ctx.signature, ctx.sig_len);
    corrupted_sig[ctx.sig_len / 2] ^= 0xFF; /* corrupt mid-point */

    psa_status_t nst = psa_verify_message(ctx.pk, PSA_ALG_ECDSA(PSA_HASH_ALG), ctx.message, MESSAGE_LEN, corrupted_sig, ctx.sig_len);
    if (nst == PSA_SUCCESS) {
        fprintf(stderr, "ERROR: EC_DSA_verify succeeded on wrong input\n");        
        return APP_ERROR;
    }

    /* 5. Safe Cleanup */
    safe_destroy_pair(&ctx);
    free(ctx.public_key);
    free(ctx.signature);
    free(ctx.message);

    printf("Test done\n");
    return APP_SUCCESS;
}