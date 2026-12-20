# Verified plaintext handoff

The default remains an immediately unlinked file in an owner-only 0700 directory.
On Linux select `--scratch-mode memfd` **in place of** `--scratch DIR` with
`modelshield-infer --loader sealed` or `modelshield-server`. In C++ leave
`LoadPolicy::scratch_directory` empty and set
`scratch_mode = modelshield::ScratchMode::sealed_memfd`. Recompile SDK clients.
Raw loaders reject either scratch option.

The signed length and configured byte ceiling are checked before allocation.
The loader creates a close-on-exec, sealable anonymous file, sets mode 0600 and
uses unbuffered writes. After stream authentication, final digest, flush and
length checks it applies and reads back WRITE, GROW, SHRINK and SEAL together.
Only then can the final trust check commit and the same handle reach llama.cpp.
Creation, policy or sealing failures abort the load. There is no fallback.
Existing deployment profiles still use their private scratch mounts.

## Limits and tests

Budget for the entire file plus the inference engine. A memfd can be swapped.
Seals prevent changes after verification, including via duplicate descriptors.
They do not prevent reading or protect against a compromised process, privileged
host, same-identity access during staging, dumps or copies in the engine.
Use isolated identities, a suitable swap policy and memory limits. The stream
wipes each used plaintext block and its own storage on unwind. No erasure
guarantee extends to libc, the kernel or inference allocations.

Run `ctest --preset debug -R memfd` for actual write/truncate denial on Linux
or explicit rejection elsewhere. Linux `secure.real` also checks the protected
output digest against both existing loaders with the same pinned weights.

References include [memfd_create](https://man7.org/linux/man-pages/man2/memfd_create.2.html),
[file seals](https://man7.org/linux/man-pages/man2/F_ADD_SEALS.2const.html)
and [libsodium memory management](https://doc.libsodium.org/memory_management).
