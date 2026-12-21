# Independent Clang audit

The build-audit job in C++ CI runs on manual dispatch and container
validation pushes. Use its exact commands on Ubuntu 24.04 with a clean
checkout. BinaryGuard is checked out by commit, built from source, then
used to collect two fresh CMake builds. Each program has its own main
and receives a separate whole-program IR check. The service uses the
Linux isolation compile switch. The CLI covers the publisher path.

For each build, match all expected first-party source files, per-unit IR,
linked and optimized policy, CMake dependency coverage, library hashes
and the final executable hash. Re-read that executable for ABI layout
and a six-rule standalone scan. The Clang diagnostic policy includes
libm for both programs. The shipping policy is unchanged. CI rejects
six evidence mutations per program and retains three JSON reports.
Never publish saved preprocessor output, scratch files or object trees.

Trusted CMake, Ninja and compiler inputs are required. The upstream
llama.cpp and HTTP archive is digest-checked and linked, outside the
first-party IR set. This experiment does not attest the GCC container
or replace any release checks. Only the native delivery jobs examine
the candidate intended for distribution.
