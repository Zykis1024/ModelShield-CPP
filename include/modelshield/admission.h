#ifndef MODELSHIELD_ADMISSION_H
#define MODELSHIELD_ADMISSION_H
#include <stddef.h>
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif

enum { MS_OK = 0, MS_INVALID = 1, MS_REJECTED = 2, MS_INTERNAL = 3 };
/* All strings are required, borrowed, NUL terminated and valid until return.
 * A successful v2 admission updates the trust store and discards plaintext. */
typedef struct ms_policy_v1 {
    size_t size;
    uint64_t max_bytes;
    const char *package_path, *public_key, *data_key, *scratch, *trust_store;
    const char *model_id, *model_version, *payload_sha256;
} ms_policy_v1;

uint32_t ms_abi_version(void);
int ms_admit_v1(const ms_policy_v1* policy);
#ifdef __cplusplus
}
#endif
#endif
