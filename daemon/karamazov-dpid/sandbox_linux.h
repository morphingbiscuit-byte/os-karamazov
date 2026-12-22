#ifndef KARAMAZOV_DPID_SANDBOX_LINUX_H
#define KARAMAZOV_DPID_SANDBOX_LINUX_H

/*
 * Give up everything the capture loop does not need (Linux only; FreeBSD uses Capsicum).
 *
 * After this call the process and anything injected into it cannot gain rights, start another
 * program, create a process, open a network socket, trace another process or load code. System
 * calls that no part of the capture loop uses fail with EPERM; the ones that only an attack
 * would use end the process.
 *
 * Returns 0 when the filter is active, 1 when the running kernel has no support for it, and -1
 * on an unexpected error.
 */
int karamazov_sandbox_enter(void);

#endif /* KARAMAZOV_DPID_SANDBOX_LINUX_H */
