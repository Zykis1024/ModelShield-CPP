#include <modelshield/admission.h>
#include <string.h>
int main(void) {
    ms_policy_v1 policy = {0};
    if (ms_abi_version() != 1 || ms_admit_v1(NULL) != MS_INVALID) return 1;
    if (ms_admit_v1(&policy) != MS_INVALID) return 2;
    policy.size = sizeof(policy);
    return ms_admit_v1(&policy) == MS_INVALID ? 0 : 3;
}
