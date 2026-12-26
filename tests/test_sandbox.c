/* The Linux system call filter of karamazov-dpid: each check runs in its own process. */
#define _GNU_SOURCE
#include "sandbox_linux.h"

#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <net/if.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/ptrace.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

enum { FINE = 0, WRONG = 3, UNSUPPORTED = 77 };

static int denied(int failed) {
    return failed && errno == EPERM ? FINE : WRONG;
}

static int run_program(void) {
    char *const argv[] = { "/bin/true", NULL };
    execv(argv[0], argv);
    return WRONG;
}
static int trace(void) {
    ptrace(PTRACE_TRACEME, 0, NULL, NULL);
    return WRONG;
}
static int new_process(void) { return denied(fork() < 0); }
static int inet_socket(void) { return denied(socket(AF_INET, SOCK_STREAM, 0) < 0); }
static int raw_socket(void) { return denied(socket(AF_PACKET, SOCK_RAW, 0) < 0); }
static int netlink_socket(void) { return denied(socket(AF_NETLINK, SOCK_RAW, 0) < 0); }
static int executable_memory(void) {
    return denied(mmap(NULL, 4096u, PROT_READ | PROT_WRITE | PROT_EXEC,
                       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0) == MAP_FAILED);
}
static int make_executable(void) {
    void *p = mmap(NULL, 4096u, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    return p == MAP_FAILED ? WRONG : denied(mprotect(p, 4096u, PROT_READ | PROT_EXEC) != 0);
}
static int other_ioctl(void) { return denied(ioctl(0, 0x5412 /* TIOCSTI */, "x") != 0); }
static int g_probe; /* opened before, as in capture.c */
static int own_addresses(void) {
    char list[1024];
    struct ifconf conf = { .ifc_len = (int)sizeof(list), .ifc_buf = list };
    struct ifreq req = { .ifr_name = "lo" };
    int fd = open("/proc/net/if_inet6", O_RDONLY | O_CLOEXEC);
    return ioctl(g_probe, SIOCGIFCONF, &conf) == 0 && ioctl(g_probe, SIOCGIFFLAGS, &req) == 0 && (fd >= 0 || errno == ENOENT) ? FINE : WRONG;
}
static int kill_other(void) { return denied(kill(getppid() > 1 ? getppid() : 1, 0) != 0); }

static int needed_calls(void) {
    struct timespec ts = { 0, 1000 };
    char *big = (char *)malloc(8u * 1024u * 1024u);
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    int out = open("/dev/null", O_WRONLY | O_CLOEXEC);

    if (big == NULL || fd < 0 || out < 0 || write(out, "x", 1u) != 1 ||
        fcntl(fd, F_SETFL, O_NONBLOCK) != 0 || nanosleep(&ts, NULL) != 0 ||
        clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return WRONG;
    }
    memset(big, 1, 8u * 1024u * 1024u);
    free(big);
    close(out);
    close(fd);
    return FINE;
}

static int check(const char *name, int (*fn)(void), int want_signal) {
    int status = 0;
    pid_t pid = fork();

    if (pid < 0) {
        perror("fork");
        return 1;
    }
    if (pid == 0) {
        int rc = karamazov_sandbox_enter();
        _exit(rc == 0 ? fn() : rc > 0 ? UNSUPPORTED : 4);
    }
    if (waitpid(pid, &status, 0) != pid) {
        return 1;
    }
    if (WIFEXITED(status) && WEXITSTATUS(status) == UNSUPPORTED) {
        printf("FAIL %s: this kernel or CPU has no filter\n", name);
        return 1;
    }
    if (want_signal ? (WIFSIGNALED(status) && WTERMSIG(status) == want_signal)
                    : (WIFEXITED(status) && WEXITSTATUS(status) == FINE)) {
        printf("ok   %s\n", name);
        return 0;
    }
    printf("FAIL %s: status %#x\n", name, (unsigned)status);
    return 1;
}

int main(void) {
    int bad = 0;

    setvbuf(stdout, NULL, _IONBF, 0u);
    bad += check("the calls the capture loop needs work", needed_calls, 0);
    g_probe = socket(AF_INET, SOCK_DGRAM, 0);
    bad += check("our own addresses can be read", own_addresses, 0);
    bad += check("starting a program ends the process", run_program, SIGSYS);
    bad += check("tracing ends the process", trace, SIGSYS);
    bad += check("no new process", new_process, 0);
    bad += check("no internet socket", inet_socket, 0);
    bad += check("no packet socket", raw_socket, 0);
    bad += check("no netlink socket", netlink_socket, 0);
    bad += check("no writable and executable memory", executable_memory, 0);
    bad += check("memory cannot become executable", make_executable, 0);
    bad += check("no terminal injection", other_ioctl, 0);
    bad += check("no signal to another process", kill_other, 0);
    return bad == 0 ? 0 : 1;
}
