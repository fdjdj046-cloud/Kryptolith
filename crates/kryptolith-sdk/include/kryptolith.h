#ifndef KRYPTOLITH_SDK_H
#define KRYPTOLITH_SDK_H
#include <stddef.h>
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif

#define KRYPTOLITH_ABI_VERSION 1u
/* Return: 0 success, 1 operation rejected/failed, 2 published but Pending,
 * 3 invalid ABI/request. No key material is returned. */
enum kryptolith_operation {
    K_OFFLINE_ENCRYPT = 1, K_OFFLINE_DECRYPT = 2,
    K_MANAGED_ENCRYPT = 3, K_MANAGED_DECRYPT = 4,
    K_GRANT = 5, K_REVOKE = 6, K_COMMIT = 7,
    K_CHECK_SERVER = 8, K_REVOKE_ID = 9
};
typedef struct { const uint8_t *data; size_t len; } kryptolith_slice;
typedef struct {
    uint32_t abi_version, operation;
    kryptolith_slice input, output, credential, server_url, ca_path, subject;
} kryptolith_request;
typedef struct {
    uint64_t bytes;
    uint8_t id[16];
    uint8_t id_kind; /* 0 none, 1 container, 2 server, 3 license */
    uint8_t pending;
    uint8_t reserved[6];
} kryptolith_result;

/* Caller owns all buffers. Every non-empty slice must point to a readable,
 * contiguous byte range for the duration of the synchronous call. Request
 * and result must be correctly aligned, and output/error storage must not
 * overlap the request or any input. A zero-length slice may be NULL.
 * Text is UTF-8 (no embedded NUL), not NUL-terminated. Credential is never
 * returned or logged by this ABI. Wipe caller credentials after returning.
 * error_buf must be writable and its capacity in 1..4096; errors are
 * NUL-terminated UTF-8. Invalid arbitrary pointers cannot be made safe.
 */
uint32_t kryptolith_abi_version(void);
int32_t kryptolith_run(const kryptolith_request *request, kryptolith_result *result,
                       uint8_t *error_buf, size_t error_cap);
/* Additive signing API. Same buffer contract as kryptolith_run.
 * For keygen the caller obtains and confirms the password.
 * key = private key for sign/issue/export, trusted public for verify.
 * document = signature/license for verify. output must be new.
 * days = 1..366 for issuance. server_id = 32 hex characters for online issuance.
 * For successful issue/verify, result.id_kind=3 and result.bytes=Unix UTC expiry.
 * For sign/file verify, result.bytes=file size. Online issue does NOT activate.
 */
#define KRYPTOLITH_SIGNING_ABI_VERSION 1u
enum kryptolith_signing_operation {
    K_KEYGEN=10, K_EXPORT_PUBLIC=11, K_SIGN_FILE=12, K_VERIFY_FILE=13,
    K_ISSUE_OFFLINE=14, K_VERIFY_OFFLINE=15, K_ISSUE_ONLINE=16, K_VERIFY_ONLINE=17
};
typedef struct {
    uint32_t abi_version, operation, days, reserved;
    kryptolith_slice input, document, key, output, credential, product, subject,
                     server_id, server_url, ca_path;
} kryptolith_signing_request;
uint32_t kryptolith_signing_abi_version(void);
int32_t kryptolith_signing_run(const kryptolith_signing_request *request, kryptolith_result *result,
                               uint8_t *error_buf, size_t error_cap);
/* Independent device ABI v1; all buffers remain owned by caller.
 * Software credential for keygen/export/verify, issuer password for issue;
 * token separately for online verify. Provider and locator explicitly selected.
 * Windows key creation uses locator=kryptolith-<id>. No silent fallback.
 * Success id_kind=4 for public export/Windows key creation, 3 for license operations.
 * Zero status on issue means created, not registered/authorized.
 */
#define KRYPTOLITH_DEVICE_ABI_VERSION 1u
enum kryptolith_device_operation {
    K_DEVICE_SOFTWARE_KEYGEN=20, K_DEVICE_WINDOWS_CREATE=21, K_DEVICE_EXPORT=22,
    K_DEVICE_ISSUE_OFFLINE=23, K_DEVICE_ISSUE_ONLINE=24,
    K_DEVICE_VERIFY_OFFLINE=25, K_DEVICE_VERIFY_ONLINE=26
};
typedef struct {
    uint32_t abi_version,operation,days,reserved;
    kryptolith_slice key,document,device_public,locator,provider,output,credential,token,
                     product,subject,server_id,server_url,ca_path;
} kryptolith_device_request;
typedef struct {
    uint64_t expires;
    uint8_t device_id[32],license_id[16],id_kind,reserved[7];
} kryptolith_device_result;
uint32_t kryptolith_device_abi_version(void);
int32_t kryptolith_device_run(const kryptolith_device_request *request,kryptolith_device_result *result,
                              uint8_t *error_buf,size_t error_cap);
/* Separate KMS ABI. Same non-overlapping buffer contract. JSON metadata only.
 * json_cap must be exactly KRYPTOLITH_KMS_JSON_CAP including terminating NUL.
 * Operations 30=status, 31=audit, 32=rotate with explicit expected version.
 * On uncertain rotation outcome read status before retrying. */
#define KRYPTOLITH_KMS_ABI_VERSION 1u
#define KRYPTOLITH_KMS_JSON_CAP 262145u
typedef struct {
    uint32_t abi_version,operation,expected_version,reserved;
    kryptolith_slice server_url,ca_path,token;
} kryptolith_kms_request;
uint32_t kryptolith_kms_abi_version(void);
int32_t kryptolith_kms_run(const kryptolith_kms_request *request,uint8_t *json,size_t json_cap,
                           uint8_t *error_buf,size_t error_cap);
/* Update ABI v1: local status (40), check (41), stage (42), verify-staged (43).
 * No installation, signing or executable launch. JSON only.
 * json_cap must equal 65537 including terminating NUL. For check/stage,
 * require manifest, payload, first two signatures; third signature optional.
 * For stage and verify-staged, destination is respectively the new or existing
 * staged directory. Trust state is initialized using the offline CLI.
 * Same valid disjoint-buffer contract as the main ABI. */
#define KRYPTOLITH_UPDATE_ABI_VERSION 1u
#define KRYPTOLITH_UPDATE_JSON_CAP 65537u
typedef struct {
    uint32_t abi_version,operation;
    kryptolith_slice state,manifest,payload,signature1,signature2,signature3,destination;
} kryptolith_update_request;
uint32_t kryptolith_update_abi_version(void);
int32_t kryptolith_update_run(const kryptolith_update_request *request,uint8_t *json,size_t json_cap,
                              uint8_t *error_buf,size_t error_cap);
#ifdef __cplusplus
}
#endif
#endif
