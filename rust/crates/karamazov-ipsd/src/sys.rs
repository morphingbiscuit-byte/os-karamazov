//! The few calls into the kernel that Rust's standard library does not offer. All `unsafe` code of the program is here;
//! what an attacker sends is only ever read by the crate `karamazov-ips` and by `netlink.rs`, which have none.

use std::io::{Error, Result};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

mod c {
    #[repr(C)]
    pub struct Pollfd {
        pub fd: i32,
        pub events: i16,
        pub revents: i16,
    }

    #[repr(C)]
    pub struct SockaddrNl {
        pub family: u16,
        pub pad: u16,
        pub pid: u32,
        pub groups: u32,
    }

    #[repr(C)]
    pub struct SockFilter {
        pub code: u16,
        pub jt: u8,
        pub jf: u8,
        pub k: u32,
    }

    #[repr(C)]
    pub struct SockFprog {
        pub len: u16,
        pub filter: *const SockFilter,
    }

    #[repr(C)]
    pub struct Rlimit {
        pub now: usize,
        pub max: usize,
    }

    extern "C" {
        pub fn socket(domain: i32, kind: i32, protocol: i32) -> i32;
        pub fn bind(fd: i32, address: *const SockaddrNl, len: u32) -> i32;
        pub fn recv(fd: i32, buffer: *mut u8, len: usize, flags: i32) -> isize;
        pub fn send(fd: i32, buffer: *const u8, len: usize, flags: i32) -> isize;
        pub fn setsockopt(fd: i32, level: i32, name: i32, value: *const i32, len: u32) -> i32;
        pub fn poll(fds: *mut Pollfd, count: usize, timeout: i32) -> i32;
        pub fn setgroups(count: usize, groups: *const u32) -> i32;
        pub fn setgid(gid: u32) -> i32;
        pub fn setuid(uid: u32) -> i32;
        pub fn geteuid() -> u32;
        pub fn prctl(option: i32, a: usize, b: usize, c: usize, d: usize) -> i32;
        pub fn capset(header: *const u32, data: *const u32) -> i32;
        pub fn signal(number: i32, handler: usize) -> usize;
        pub fn setitimer(which: i32, new: *const [isize; 4], old: *mut [isize; 4]) -> i32;
        pub fn _exit(code: i32) -> !;
    }
}

const AF_NETLINK: i32 = 16;
const NETLINK_NETFILTER: i32 = 12;
const SOCK_RAW: i32 = 3;
const SOCK_CLOEXEC: i32 = 0x80000;
const SOL_NETLINK: i32 = 270;
const NETLINK_NO_ENOBUFS: i32 = 5;
#[cfg(any(target_arch = "mips", target_arch = "mips64"))]
const RECEIVE_BUFFER: (i32, i32) = (0xffff, 33);
#[cfg(not(any(target_arch = "mips", target_arch = "mips64")))]
const RECEIVE_BUFFER: (i32, i32) = (1, 33);
const MSG_DONTWAIT: i32 = 0x40;
const CAP_NET_ADMIN: u32 = 12;

fn check(result: i32) -> Result<i32> {
    if result < 0 {
        Err(Error::last_os_error())
    } else {
        Ok(result)
    }
}

pub struct Netlink(OwnedFd);

impl Netlink {
    /// A socket for the packet queues and packet copies of the kernel's firewall.
    pub fn open(buffer: i32) -> Result<Netlink> {
        // SAFETY: no pointers are passed; the result is checked before it is owned.
        let fd = check(unsafe { c::socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_NETFILTER) })?;
        // SAFETY: `fd` was just opened and nobody else has it.
        let fd = unsafe { OwnedFd::from_raw_fd(fd) };
        let address = c::SockaddrNl {
            family: AF_NETLINK as u16,
            pad: 0,
            pid: 0,
            groups: 0,
        };
        // SAFETY: `address` is a complete sockaddr_nl of 12 bytes and lives during the call.
        check(unsafe { c::bind(fd.as_raw_fd(), &address, 12) })?;
        let this = Netlink(fd);
        this.option(RECEIVE_BUFFER.0, RECEIVE_BUFFER.1, buffer)?;
        this.option(SOL_NETLINK, NETLINK_NO_ENOBUFS, 1)?;
        Ok(this)
    }

    fn option(&self, level: i32, name: i32, value: i32) -> Result<()> {
        // SAFETY: the value is one i32 that lives during the call, and its length is stated.
        check(unsafe { c::setsockopt(self.0.as_raw_fd(), level, name, &value, 4) }).map(drop)
    }

    /// Reads one message without waiting. `None` if there is none.
    pub fn receive(&self, buffer: &mut [u8]) -> Result<Option<usize>> {
        // SAFETY: the kernel writes at most `buffer.len()` bytes into `buffer`.
        let n = unsafe {
            c::recv(
                self.0.as_raw_fd(),
                buffer.as_mut_ptr(),
                buffer.len(),
                MSG_DONTWAIT,
            )
        };
        if n >= 0 {
            return Ok(Some((n as usize).min(buffer.len())));
        }
        let error = Error::last_os_error();
        match error.kind() {
            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted => Ok(None),
            _ => Err(error),
        }
    }

    pub fn send(&self, message: &[u8]) -> Result<()> {
        // SAFETY: the kernel reads `message.len()` bytes of `message`.
        let n = unsafe { c::send(self.0.as_raw_fd(), message.as_ptr(), message.len(), 0) };
        if n < 0 {
            Err(Error::last_os_error())
        } else {
            Ok(())
        }
    }

    /// Waits until there is something to read, at most so many milliseconds.
    pub fn wait(&self, timeout: i32) {
        let mut one = c::Pollfd {
            fd: self.0.as_raw_fd(),
            events: 1,
            revents: 0,
        };
        // SAFETY: one complete pollfd that lives during the call.
        unsafe { c::poll(&mut one, 1, timeout) };
    }
}

static STOP: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

extern "C" fn on_stop(_: i32) {
    STOP.store(true, std::sync::atomic::Ordering::Relaxed);
}

pub fn stopping() -> bool {
    STOP.load(std::sync::atomic::Ordering::Relaxed)
}

pub fn stop_on_signals() {
    let handler: extern "C" fn(i32) = on_stop;
    for number in [2, 15] {
        // SAFETY: the handler only sets an atomic flag, which is allowed in a signal handler.
        unsafe { c::signal(number, handler as usize) };
    }
}

/// Odd while a packet is being read. A step that the watch has seen before means that it takes far too long.
static STEP: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
static SEEN: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

pub fn next_step() {
    STEP.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
}

extern "C" fn on_watch(_: i32) {
    let step = STEP.load(std::sync::atomic::Ordering::Relaxed);
    if step % 2 == 1 && SEEN.swap(step, std::sync::atomic::Ordering::Relaxed) == step {
        // SAFETY: `_exit` may be called in a signal handler.
        unsafe { c::_exit(3) }
    }
}

/// Held packets wait for this program. If a fault makes it read one packet for seconds, it ends: the kernel then lets
/// packets pass, and procd starts it again.
pub fn watch_over_steps() -> Result<()> {
    const ALARM: i32 = 26;
    const OWN_TIME: i32 = 1;
    let handler: extern "C" fn(i32) = on_watch;
    // Every second of processor time that this program used itself, so a busy router does not count. The four numbers are two times, each in seconds and microseconds.
    let time = [1isize, 0, 1, 0];
    // SAFETY: the handler reads and sets atomic numbers and may call `_exit`; the times live during the call.
    unsafe {
        c::signal(ALARM, handler as usize);
        check(c::setitimer(OWN_TIME, &time, std::ptr::null_mut())).map(drop)
    }
}

pub fn is_root() -> bool {
    // SAFETY: this call has no arguments and cannot fail.
    unsafe { c::geteuid() == 0 }
}

/// Becomes the service user for good. `keep`: `limit_rights` comes next and needs the rights once more.
pub fn become_user(uid: u32, gid: u32, keep: bool) -> Result<()> {
    const KEEP_CAPS: i32 = 8;
    // SAFETY: `setgroups` reads one u32; the other calls take numbers only.
    unsafe {
        check(c::prctl(KEEP_CAPS, usize::from(keep), 0, 0, 0))?;
        check(c::setgroups(1, &gid))?;
        check(c::setgid(gid))?;
        check(c::setuid(uid)).map(drop)
    }
}

/// Gives up every right of root. `firewall`: keep the one that answering for a held packet needs.
pub fn limit_rights(firewall: bool) -> Result<()> {
    let rights = if firewall { 1 << CAP_NET_ADMIN } else { 0 };
    // Version 3 of the interface: effective, permitted and inheritable rights, twice 32 bits.
    let (header, data) = ([0x2008_0522u32, 0], [rights, rights, 0, 0, 0, 0u32]);
    // SAFETY: both arrays have the size that version 3 states and live during the call.
    check(unsafe { c::capset(header.as_ptr(), data.as_ptr()) }).map(drop)
}

#[cfg(target_arch = "x86_64")]
mod calls {
    pub const ARCH: u32 = 0xc000_003e;
    pub const MMAP: &[u32] = &[9];
    pub const MPROTECT: u32 = 10;
    pub const SOCKET: u32 = 41;
    pub const IOCTL: u32 = 16;
    /// poll, recvfrom, sendto, clock_gettime, read, write, close, brk, munmap, mremap, madvise, connect, fcntl, open,
    /// openat, rename, renameat, futex, getrandom, rt_sigreturn, rt_sigprocmask, rt_sigaction, sigaltstack,
    /// restart_syscall, exit, exit_group, ppoll, writev, renameat2
    pub const ALLOWED: &[u32] = &[
        7, 45, 44, 228, 0, 1, 3, 12, 11, 25, 28, 42, 72, 2, 257, 82, 264, 202, 318, 15, 14, 13, 131, 219, 60,
        231, 271, 20, 316,
    ];
}

#[cfg(target_arch = "aarch64")]
mod calls {
    pub const ARCH: u32 = 0xc000_00b7;
    pub const MMAP: &[u32] = &[222];
    pub const MPROTECT: u32 = 226;
    pub const SOCKET: u32 = 198;
    pub const IOCTL: u32 = 29;
    /// The same calls, where this processor has them.
    pub const ALLOWED: &[u32] = &[
        73, 207, 206, 113, 63, 64, 57, 214, 215, 216, 233, 203, 25, 56, 38, 276, 98, 278, 139, 135, 134, 132,
        128, 93, 94, 66,
    ];
}

#[cfg(target_arch = "arm")]
mod calls {
    pub const ARCH: u32 = 0x4000_0028;
    pub const MMAP: &[u32] = &[192, 90];
    pub const MPROTECT: u32 = 125;
    pub const SOCKET: u32 = 281;
    pub const IOCTL: u32 = 54;
    /// The same calls, with recv, send, sigreturn and the versions with 64 bit times.
    pub const ALLOWED: &[u32] = &[
        168, 292, 291, 290, 289, 263, 403, 3, 4, 6, 45, 91, 163, 220, 283, 221, 55, 5, 322, 38, 329, 240,
        422, 384, 173, 119, 175, 174, 186, 0, 1, 248, 336, 414, 146, 382,
    ];
}

/// Gives up every system call that the main loop does not need. Returns false if this processor has no list or the
/// kernel no filter.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64", target_arch = "arm"))]
pub fn confine() -> Result<bool> {
    const LOAD: u16 = 0x20;
    const EQUAL: u16 = 0x15;
    const ANY_BIT: u16 = 0x45;
    const RETURN: u16 = 0x06;
    const ALLOW: u32 = 0x7fff_0000;
    const REFUSE: u32 = 0x0005_0001; // EPERM
    const KILL: u32 = 0x8000_0000;
    const PROT_EXEC: u32 = 4;
    const AF_UNIX: u32 = 1;
    const FIONBIO: u32 = 0x5421;
    let op = |code, jt, jf, k| c::SockFilter { code, jt, jf, k };
    // Offsets in struct seccomp_data: number 0, architecture 4, arguments from 16 on, 8 bytes each. These processors
    // are little-endian here, so the low half comes first.
    let argument = |n: u32| 16 + 8 * n;
    let mut f = vec![
        op(LOAD, 0, 0, 4),
        op(EQUAL, 1, 0, calls::ARCH),
        op(RETURN, 0, 0, KILL),
        op(LOAD, 0, 0, 0),
    ];
    for &number in calls::ALLOWED {
        f.extend([op(EQUAL, 0, 1, number), op(RETURN, 0, 0, ALLOW)]);
    }
    // Memory, but never memory that can be run.
    for &number in calls::MMAP.iter().chain([&calls::MPROTECT]) {
        f.extend([
            op(EQUAL, 0, 4, number),
            op(LOAD, 0, 0, argument(2)),
            op(ANY_BIT, 0, 1, PROT_EXEC),
            op(RETURN, 0, 0, REFUSE),
            op(RETURN, 0, 0, ALLOW),
        ]);
    }
    // Only to make a socket non-blocking.
    f.extend([
        op(EQUAL, 0, 4, calls::IOCTL),
        op(LOAD, 0, 0, argument(1)),
        op(EQUAL, 0, 1, FIONBIO),
        op(RETURN, 0, 0, ALLOW),
        op(RETURN, 0, 0, REFUSE),
    ]);
    // Local sockets only, to reach the engine again after it was restarted.
    f.extend([
        op(EQUAL, 0, 4, calls::SOCKET),
        op(LOAD, 0, 0, argument(0)),
        op(EQUAL, 0, 1, AF_UNIX),
        op(RETURN, 0, 0, ALLOW),
        op(RETURN, 0, 0, REFUSE),
        op(RETURN, 0, 0, REFUSE),
    ]);
    let program = c::SockFprog {
        len: f.len() as u16,
        filter: f.as_ptr(),
    };
    // SAFETY: `program` points to `f`, which lives until after the call; the kernel copies it.
    let result = unsafe { c::prctl(22, 2, std::ptr::addr_of!(program) as usize, 0, 0) };
    if result == 0 {
        return Ok(true);
    }
    match Error::last_os_error() {
        e if matches!(e.raw_os_error(), Some(22 | 38)) => Ok(false),
        e => Err(e),
    }
}

#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64", target_arch = "arm")))]
pub fn confine() -> Result<bool> {
    Ok(false)
}

/// No new rights through other programs, and no memory dump, which would hold other people's traffic.
pub fn no_new_rights() -> Result<()> {
    extern "C" {
        fn setrlimit(what: i32, limit: *const c::Rlimit) -> i32;
    }
    let none = c::Rlimit { now: 0, max: 0 };
    // SAFETY: `none` lives during the call; the other calls take numbers only. RLIMIT_CORE is 4.
    unsafe {
        check(setrlimit(4, &none))?;
        check(c::prctl(4, 0, 0, 0, 0))?;
        check(c::prctl(38, 1, 0, 0, 0)).map(drop)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Starts this test program again, and that copy never finishes reading its packet.
    #[test]
    fn a_program_that_hangs_ends() {
        if std::env::var_os("HANG").is_some() {
            watch_over_steps().unwrap();
            next_step();
            loop {
                std::hint::spin_loop();
            }
        }
        let start = std::time::Instant::now();
        let end = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "sys::tests::a_program_that_hangs_ends"])
            .env("HANG", "1")
            .output()
            .unwrap();
        assert_eq!(end.status.code(), Some(3));
        assert!(start.elapsed().as_secs() < 60);
    }
}
