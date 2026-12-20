#include "modelshield/admission.h"
#include "modelshield/trust.hpp"

extern "C" uint32_t ms_abi_version() { return 1; }

extern "C" int ms_admit_v1(const ms_policy_v1* p) {
    using namespace modelshield;
    if (!p || p->size != sizeof(*p) || !p->max_bytes || p->max_bytes > max_payload_bytes) {
        return MS_INVALID;
    }
    for (const auto* field : {p->package_path, p->public_key, p->data_key, p->scratch,
                              p->trust_store, p->model_id, p->model_version, p->payload_sha256}) {
        if (!field || !*field) return MS_INVALID;
    }
    try {
        const std::string_view pin(p->payload_sha256);
        if (pin.size() != 64 || pin.find_first_not_of("0123456789abcdef") != pin.npos) {
            return MS_INVALID;
        }
        LoadPolicy policy{p->public_key, p->data_key, p->scratch, {p->model_id, p->model_version}};
        policy.trust_store = p->trust_store;
        policy.max_plaintext_bytes = p->max_bytes;
        policy.payload_sha256 = pin;
        (void)admit_release(p->package_path, policy);
        return MS_OK;
    } catch (const PackageError&) {
        return MS_REJECTED;
    } catch (...) {
        return MS_INTERNAL;
    }
}
