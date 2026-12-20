/* Minimal C example: check an Offline license. Link the trusted Kryptolith SDK.
 * In a real application, product/subject and trusted public key are app policy,
 * not values accepted from the untrusted license. This example takes them as
 * arguments for a reproducible lab check. No code execution or decryption.
 */
#include "kryptolith.h"
#include <stdio.h>
#include <string.h>

static kryptolith_slice text(const char *s) {
    kryptolith_slice result = {(const uint8_t *)s, strlen(s)};
    return result;
}
int main(int argc, char **argv) {
    if (argc != 5) {
        fprintf(stderr, "Usage: verify_license <license.klic> <trusted.kpub> <product> <subject>\n");
        return 2;
    }
    if (kryptolith_signing_abi_version() != KRYPTOLITH_SIGNING_ABI_VERSION) {
        fprintf(stderr, "SDK ABI mismatch\n"); return 1;
    }
    kryptolith_signing_request request = {0};
    kryptolith_result result = {0};
    uint8_t error[1024] = {0};
    request.abi_version = KRYPTOLITH_SIGNING_ABI_VERSION;
    request.operation = K_VERIFY_OFFLINE;
    request.document = text(argv[1]);
    request.key = text(argv[2]);
    request.product = text(argv[3]);
    request.subject = text(argv[4]);
    int rc = kryptolith_signing_run(&request, &result, error, sizeof error);
    if (rc != 0 || result.id_kind != 3) {
        fprintf(stderr, "License denied: %s\n", (const char *)error);
        return 1;
    }
    puts("Offline license valid.");
    return 0;
}
