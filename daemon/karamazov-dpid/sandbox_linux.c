#if defined(__linux__)
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#endif

#include "sandbox_linux.h"

#if defined(__linux__)

#include <errno.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <linux/sockios.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/syscall.h>

#ifndef SECCOMP_RET_KILL_PROCESS
#define SECCOMP_RET_KILL_PROCESS SECCOMP_RET_KILL
#endif

/* The audit name of the CPU this file is compiled for: a call made through another ABI is refused. */
#if defined(__x86_64__)
#define KZ_AUDIT_ARCH AUDIT_ARCH_X86_64
#elif defined(__i386__)
#define KZ_AUDIT_ARCH AUDIT_ARCH_I386
#elif defined(__aarch64__)
#if defined(__AARCH64EB__)
#define KZ_AUDIT_ARCH EM_AARCH64 /* big-endian kernels report no other value */
#else
#define KZ_AUDIT_ARCH AUDIT_ARCH_AARCH64
#endif
#elif defined(__arm__)
#if defined(__ARMEB__)
#define KZ_AUDIT_ARCH AUDIT_ARCH_ARMEB
#else
#define KZ_AUDIT_ARCH AUDIT_ARCH_ARM
#endif
#elif defined(__mips__) && !defined(__mips64)
#if defined(__MIPSEB__)
#define KZ_AUDIT_ARCH AUDIT_ARCH_MIPS
#else
#define KZ_AUDIT_ARCH AUDIT_ARCH_MIPSEL
#endif
#elif defined(__riscv) && (__riscv_xlen == 64)
#define KZ_AUDIT_ARCH AUDIT_ARCH_RISCV64
#endif

#ifdef KZ_AUDIT_ARCH

#define ARG_LOW(n)                                                       \
    (offsetof(struct seccomp_data, args) + 8u * (n) +                    \
     (__BYTE_ORDER__ == __ORDER_BIG_ENDIAN__ ? 4u : 0u))

#define LOAD(off) BPF_STMT(BPF_LD | BPF_W | BPF_ABS, (off))
#define RET(what) BPF_STMT(BPF_RET | BPF_K, (what))
#define DENY (SECCOMP_RET_ERRNO | (uint32_t)EPERM)

/* On a match: return. The system call number stays loaded for the next comparison. */
#define ON(nr, what)                                                     \
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)(nr), 0, 1), RET(what)
/* Allow only if argument n has this value; the program returns either way. */
#define ONLY_IF(nr, n, value)                                            \
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)(nr), 0, 4),           \
        LOAD(ARG_LOW(n)),                                                \
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)(value), 0, 1),    \
        RET(SECCOMP_RET_ALLOW), RET(DENY)
#define ONLY_IF_EITHER(nr, n, value, other)                              \
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)(nr), 0, 5),           \
        LOAD(ARG_LOW(n)),                                                \
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)(value), 1, 0),    \
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)(other), 0, 1),    \
        RET(SECCOMP_RET_ALLOW), RET(DENY)
/* Allow only if none of these bits is set in argument n. */
#define UNLESS_BITS(nr, n, bits)                                         \
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)(nr), 0, 4),           \
        LOAD(ARG_LOW(n)),                                                \
        BPF_JUMP(BPF_JMP | BPF_JSET | BPF_K, (uint32_t)(bits), 0, 1),    \
        RET(DENY), RET(SECCOMP_RET_ALLOW)

static struct sock_filter g_filter[] = {
    LOAD(offsetof(struct seccomp_data, arch)),
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, KZ_AUDIT_ARCH, 1, 0),
    RET(SECCOMP_RET_KILL_PROCESS),
    LOAD(offsetof(struct seccomp_data, nr)),
#if defined(__x86_64__)
    /* The x32 ABI shares the audit name with x86-64 and sets this bit in the number. */
    BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, 0x40000000u, 0, 1),
    RET(SECCOMP_RET_KILL_PROCESS),
#endif

    /* The capture loop, most frequent first. */
#ifdef __NR_poll
    ON(__NR_poll, SECCOMP_RET_ALLOW),
#endif
#ifdef __NR_ppoll
    ON(__NR_ppoll, SECCOMP_RET_ALLOW),
#endif
#ifdef __NR_ppoll_time64
    ON(__NR_ppoll_time64, SECCOMP_RET_ALLOW),
#endif
#ifdef __NR_clock_gettime
    ON(__NR_clock_gettime, SECCOMP_RET_ALLOW),
#endif
#ifdef __NR_clock_gettime64
    ON(__NR_clock_gettime64, SECCOMP_RET_ALLOW),
#endif
#ifdef __NR_gettimeofday
    ON(__NR_gettimeofday, SECCOMP_RET_ALLOW),
#endif
#ifdef __NR_send
    ON(__NR_send, SECCOMP_RET_ALLOW),
#endif
#ifdef __NR_sendto
    ON(__NR_sendto, SECCOMP_RET_ALLOW),
#endif
#ifdef __NR_recv
    ON(__NR_recv, SECCOMP_RET_ALLOW),
#endif
#ifdef __NR_recvfrom
    ON(__NR_recvfrom, SECCOMP_RET_ALLOW),
#endif
#ifdef __NR_recvmsg
    ON(__NR_recvmsg, SECCOMP_RET_ALLOW),
#endif
    ON(__NR_read, SECCOMP_RET_ALLOW),
    ON(__NR_write, SECCOMP_RET_ALLOW),
    ON(__NR_writev, SECCOMP_RET_ALLOW),
    ON(__NR_close, SECCOMP_RET_ALLOW),
    ON(__NR_getsockopt, SECCOMP_RET_ALLOW), /* capture counters */

    /* Memory: more of it, but never executable. */
    ON(__NR_brk, SECCOMP_RET_ALLOW),
    ON(__NR_munmap, SECCOMP_RET_ALLOW),
    ON(__NR_madvise, SECCOMP_RET_ALLOW),
#ifdef __NR_mremap
    ON(__NR_mremap, SECCOMP_RET_ALLOW),
#endif
#ifdef __NR_mmap
    UNLESS_BITS(__NR_mmap, 2u, PROT_EXEC),
#endif
#ifdef __NR_mmap2
    UNLESS_BITS(__NR_mmap2, 2u, PROT_EXEC),
#endif
    UNLESS_BITS(__NR_mprotect, 2u, PROT_EXEC),

    /* The statistics file; file permissions of the service user still apply. */
#ifdef __NR_open
    ON(__NR_open, SECCOMP_RET_ALLOW),
#endif
    ON(__NR_openat, SECCOMP_RET_ALLOW),
#ifdef __NR_renameat
    ON(__NR_renameat, SECCOMP_RET_ALLOW),
#endif
#ifdef __NR_renameat2
    ON(__NR_renameat2, SECCOMP_RET_ALLOW),
#endif
#ifdef __NR_fstat
    ON(__NR_fstat, SECCOMP_RET_ALLOW),
#endif
#ifdef __NR_fstat64
    ON(__NR_fstat64, SECCOMP_RET_ALLOW),
#endif
#ifdef __NR_statx
    ON(__NR_statx, SECCOMP_RET_ALLOW),
#endif

    /* Reconnect to the local receivers. No other kind of socket can be created. */
    ONLY_IF(__NR_socket, 0u, AF_UNIX),
    ON(__NR_connect, SECCOMP_RET_ALLOW),
    ON(__NR_fcntl, SECCOMP_RET_ALLOW),
#ifdef __NR_fcntl64
    ON(__NR_fcntl64, SECCOMP_RET_ALLOW),
#endif
#ifdef __NR_setsockopt
    ON(__NR_setsockopt, SECCOMP_RET_ALLOW), /* pcap_close() */
#endif
    ONLY_IF_EITHER(__NR_ioctl, 1u, SIOCGIFFLAGS, SIOCGIFCONF), /* whether an interface is up, and our own addresses */

    /* Signals, locks, stopping. */
    ON(__NR_rt_sigreturn, SECCOMP_RET_ALLOW),
#ifdef __NR_sigreturn
    ON(__NR_sigreturn, SECCOMP_RET_ALLOW),
#endif
    ON(__NR_rt_sigprocmask, SECCOMP_RET_ALLOW),
    ON(__NR_rt_sigaction, SECCOMP_RET_ALLOW),
    ON(__NR_restart_syscall, SECCOMP_RET_ALLOW),
    ON(__NR_futex, SECCOMP_RET_ALLOW),
#ifdef __NR_futex_time64
    ON(__NR_futex_time64, SECCOMP_RET_ALLOW),
#endif
#ifdef __NR_nanosleep
    ON(__NR_nanosleep, SECCOMP_RET_ALLOW),
#endif
#ifdef __NR_clock_nanosleep
    ON(__NR_clock_nanosleep, SECCOMP_RET_ALLOW),
#endif
#ifdef __NR_clock_nanosleep_time64
    ON(__NR_clock_nanosleep_time64, SECCOMP_RET_ALLOW),
#endif
#ifdef __NR_getrandom
    ON(__NR_getrandom, SECCOMP_RET_ALLOW),
#endif
    ON(__NR_getpid, SECCOMP_RET_ALLOW),
    ON(__NR_exit, SECCOMP_RET_ALLOW),
    ON(__NR_exit_group, SECCOMP_RET_ALLOW),

    /* Nothing in this program calls these: an attempt means that it was taken over. */
    ON(__NR_execve, SECCOMP_RET_KILL_PROCESS),
#ifdef __NR_execveat
    ON(__NR_execveat, SECCOMP_RET_KILL_PROCESS),
#endif
    ON(__NR_ptrace, SECCOMP_RET_KILL_PROCESS),
#ifdef __NR_process_vm_writev
    ON(__NR_process_vm_writev, SECCOMP_RET_KILL_PROCESS),
#endif
    RET(DENY),
};

int karamazov_sandbox_enter(void) {
    const struct rlimit none = { 0, 0 };
    struct sock_fprog prog;

    prog.len = (unsigned short)(sizeof(g_filter) / sizeof(g_filter[0]));
    prog.filter = g_filter;

    /* No memory dump: it would hold captured traffic. */
    if (setrlimit(RLIMIT_CORE, &none) != 0 || prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) != 0) {
        return -1;
    }
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) {
        return -1;
    }
    if (prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog, 0, 0) != 0) {
        return (errno == EINVAL || errno == ENOSYS) ? 1 : -1;
    }
    return 0;
}

#else /* a CPU this file has no system call table for */

int karamazov_sandbox_enter(void) {
    return prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == 0 ? 1 : -1;
}

#endif /* KZ_AUDIT_ARCH */

#else /* not Linux */

int karamazov_sandbox_enter(void) {
    return 1;
}

#endif
