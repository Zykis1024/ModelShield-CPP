#pragma once

// Compiled only into the Linux release server. Probes run in separate processes.
#include <fcntl.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/magic.h>
#include <linux/seccomp.h>
#include <sched.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/statvfs.h>
#include <sys/syscall.h>
#include <unistd.h>

#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <fstream>
#include <iostream>
#include <string>
#include <vector>

namespace modelshield::isolation {
#if defined(__x86_64__) && !defined(__ILP32__)
constexpr unsigned int architecture = AUDIT_ARCH_X86_64;
#elif defined(__aarch64__) && !defined(__AARCH64EB__)
constexpr unsigned int architecture = AUDIT_ARCH_AARCH64;
#else
#error Unsupported release ABI
#endif

[[noreturn]] inline void refuse(const char* reason) {
    // Do not unwind past live listener threads or publish a partially isolated engine.
    std::cerr << "isolation_failed " << reason << std::endl;
    std::_Exit(78);
}

inline void preflight() {
    if (geteuid() == 0 || getegid() == 0 || getpid() != 1) refuse("identity");
    if (prctl(PR_GET_NO_NEW_PRIVS, 0L, 0L, 0L, 0L) != 1 ||
        prctl(PR_GET_SECCOMP) != SECCOMP_MODE_FILTER) refuse("outer_policy");
    if (prctl(PR_SET_DUMPABLE, 0L) || prctl(PR_GET_DUMPABLE) != 0) refuse("dumpable");
    umask(0077);
    rlimit limit{};
    if (getrlimit(RLIMIT_CORE, &limit) || limit.rlim_cur || limit.rlim_max ||
        getrlimit(RLIMIT_NOFILE, &limit) || limit.rlim_cur != 256 || limit.rlim_max != 256)
        refuse("rlimit");

    std::ifstream status("/proc/self/status");
    std::string line;
    int caps = 0;
    while (std::getline(status, line)) {
        if (line.starts_with("Cap")) {
            if (line.substr(line.find(':') + 1).find_first_not_of(" \t0") != std::string::npos)
                refuse("capabilities");
            ++caps;
        }
    }
    if (caps != 5) refuse("capability_count");

    for (const auto* path : {"/", "/model", "/keys/data.key", "/trust/publisher.pub.pem"}) {
        struct statvfs fs{};
        if (statvfs(path, &fs) || !(fs.f_flag & ST_RDONLY)) refuse("readonly");
    }
    struct statfs kind{};
    struct statvfs fs{};
    struct stat mode{};
    constexpr auto protection = ST_NOSUID | ST_NODEV | ST_NOEXEC;
    if (statfs("/scratch", &kind) || kind.f_type != TMPFS_MAGIC ||
        statvfs("/scratch", &fs) || (fs.f_flag & protection) != protection ||
        (fs.f_flag & ST_RDONLY) || fs.f_blocks * fs.f_frsize != (544UL << 20) ||
        stat("/scratch", &mode) || mode.st_uid != geteuid() || mode.st_gid != getegid() ||
        (mode.st_mode & 07777) != 0700) refuse("scratch");

    if (statfs("/sys/fs/cgroup", &kind) || kind.f_type != CGROUP2_SUPER_MAGIC) refuse("cgroup");
    auto control = [](const char* file, const char* expected) {
        std::ifstream stream(std::string("/sys/fs/cgroup/") + file);
        std::string value;
        if (!std::getline(stream, value) || value != expected) refuse(file);
    };
    control("cpu.max", "200000 100000");
    control("memory.max", "2147483648");
    control("memory.swap.max", "0");
    control("pids.max", "128");
}

// Both filters default to EPERM. Install before loading and again before publishing
// ready/failed. TSYNC covers existing workers, new threads inherit the same filters.
inline void restrict_calls(bool loading) {
    constexpr unsigned allow = SECCOMP_RET_ALLOW;
    constexpr unsigned deny = SECCOMP_RET_ERRNO | EPERM;
    std::vector<sock_filter> code;
    auto load = [&](unsigned offset) {
        code.push_back(BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offset));
    };
    auto eq = [&](unsigned value, unsigned char yes, unsigned char no) {
        code.push_back(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, value, yes, no));
    };
    auto result = [&](unsigned action) { code.push_back(BPF_STMT(BPF_RET | BPF_K, action)); };
    auto rule = [&](unsigned nr, unsigned action) {
        eq(nr, 0, 1);
        result(action);
    };
    load(offsetof(seccomp_data, arch));
    eq(architecture, 1, 0);
    result(SECCOMP_RET_KILL_PROCESS);
    load(offsetof(seccomp_data, nr));
    // For the pinned glibc, ENOSYS selects pthread's flag-checkable clone ABI.
    rule(SYS_clone3, SECCOMP_RET_ERRNO | ENOSYS);
    constexpr unsigned thread_flags = CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND |
        CLONE_THREAD | CLONE_SYSVSEM | CLONE_SETTLS | CLONE_PARENT_SETTID | CLONE_CHILD_CLEARTID;
    eq(SYS_clone, 0, 4);
    load(offsetof(seccomp_data, args[0]));
    eq(thread_flags, 0, 1);
    result(allow);
    result(deny);
    for (unsigned nr : {SYS_mmap, SYS_mprotect}) {
        eq(nr, 0, 4);
        load(offsetof(seccomp_data, args[2]));
        code.push_back(BPF_JUMP(BPF_JMP | BPF_JSET | BPF_K, PROT_EXEC, 0, 1));
        result(deny);
        result(allow);
    }
    if (loading) {
        for (unsigned nr : {SYS_openat, SYS_unlinkat, SYS_getdents64, SYS_readlinkat,
                            SYS_statfs, SYS_fstatfs, SYS_seccomp, SYS_mlock, SYS_munlock})
            rule(nr, allow);
#ifdef SYS_readlink
        rule(SYS_readlink, allow);
#endif
    }
    for (unsigned nr : {
        SYS_read, SYS_write, SYS_readv, SYS_writev, SYS_pread64, SYS_close, SYS_lseek,
        SYS_newfstatat, SYS_fstat, SYS_statx, SYS_fcntl, SYS_dup, SYS_dup3,
        SYS_brk, SYS_madvise, SYS_mremap, SYS_munmap, SYS_getrandom,
        SYS_rt_sigaction, SYS_rt_sigprocmask, SYS_rt_sigreturn, SYS_sigaltstack,
        SYS_exit, SYS_exit_group, SYS_futex, SYS_set_robust_list, SYS_rseq,
        SYS_clock_gettime, SYS_clock_nanosleep, SYS_nanosleep, SYS_gettimeofday,
        SYS_getpid, SYS_gettid, SYS_getuid, SYS_geteuid, SYS_getgid, SYS_getegid,
        SYS_sched_yield, SYS_sched_getaffinity, SYS_getcpu, SYS_getrusage, SYS_sysinfo,
        SYS_accept, SYS_accept4, SYS_listen, SYS_getpeername, SYS_getsockname,
        SYS_getsockopt, SYS_setsockopt, SYS_sendto, SYS_recvfrom, SYS_shutdown,
        SYS_ppoll, SYS_pselect6,
#ifdef SYS_poll
        SYS_poll,
#endif
#ifdef SYS_select
        SYS_select,
#endif
#ifdef SYS_time
        SYS_time,
#endif
    }) rule(nr, allow);
    result(deny);
    sock_fprog filter{static_cast<unsigned short>(code.size()), code.data()};
    if (syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, SECCOMP_FILTER_FLAG_TSYNC, &filter) != 0)
        refuse("tsync");
    // Harmless active checks. Never touch a secret, execute code or initiate a connection.
    if (socket(AF_INET, SOCK_STREAM, 0) != -1 || errno != EPERM ||
        mprotect(nullptr, 0, PROT_EXEC) != -1 || errno != EPERM) refuse("negative_control");
    if (!loading && (syscall(SYS_openat, AT_FDCWD, "/", O_RDONLY, 0) != -1 || errno != EPERM))
        refuse("reopen");
}
}  // namespace modelshield::isolation
