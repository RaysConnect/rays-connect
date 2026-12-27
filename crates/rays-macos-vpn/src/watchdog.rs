//! Kernel process-exit watch owned by the helper, independent of UI shutdown handlers.
//! No proxy probes: saturation or remote outages must not restore direct networking.
use std::{
    io,
    mem::MaybeUninit,
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
};

pub fn process_start(pid: u32, uid: u32) -> io::Result<u64> {
    if pid <= 1 || pid > i32::MAX as u32 {
        return Err(io::Error::other("Invalid app process"));
    }
    let mut info = MaybeUninit::<libc::proc_bsdinfo>::zeroed();
    // SAFETY: the buffer is sized for PROC_PIDTBSDINFO and initialized before use.
    let count = unsafe {
        libc::proc_pidinfo(
            pid as i32,
            libc::PROC_PIDTBSDINFO,
            0,
            info.as_mut_ptr().cast(),
            size_of::<libc::proc_bsdinfo>() as i32,
        )
    };
    if count != size_of::<libc::proc_bsdinfo>() as i32 {
        return Err(io::Error::other("App process is no longer available"));
    }
    let info = unsafe { info.assume_init() };
    if info.pbi_uid != uid || info.pbi_pid != pid {
        return Err(io::Error::other("App process identity does not match"));
    }
    Ok(info.pbi_start_tvsec * 1_000_000 + info.pbi_start_tvusec)
}

pub struct ProcessWatch {
    queue: OwnedFd,
    exited: bool,
}
impl ProcessWatch {
    /// Register before touching routes; reject a dead, replaced or wrong-user owner.
    pub fn new(pid: u32, uid: u32, expected_start: Option<u64>) -> io::Result<Self> {
        let start = process_start(pid, uid)?;
        if expected_start.is_some_and(|expected| expected != start) {
            return Err(io::Error::other(
                "App process was replaced during VPN setup",
            ));
        }
        // SAFETY: successful kqueue returns a new owned descriptor.
        let fd = unsafe { libc::kqueue() };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let queue = unsafe { OwnedFd::from_raw_fd(fd) };
        if unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
            return Err(io::Error::last_os_error());
        }
        let event = libc::kevent {
            ident: pid as usize,
            filter: libc::EVFILT_PROC,
            flags: libc::EV_ADD | libc::EV_ONESHOT,
            fflags: libc::NOTE_EXIT,
            data: 0,
            udata: std::ptr::null_mut(),
        };
        // SAFETY: pointers refer to one initialized input event; no output requested.
        if unsafe { libc::kevent(fd, &event, 1, std::ptr::null_mut(), 0, std::ptr::null()) } < 0 {
            return Err(io::Error::last_os_error());
        }
        if process_start(pid, uid)? != start {
            return Err(io::Error::other(
                "App process changed during watch registration",
            ));
        }
        Ok(Self {
            queue,
            exited: false,
        })
    }
    pub fn exited(&mut self) -> io::Result<bool> {
        if self.exited {
            return Ok(true);
        }
        let mut event = MaybeUninit::<libc::kevent>::zeroed();
        let no_wait = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        // SAFETY: output has room for one event; timeout is nonblocking.
        let count = unsafe {
            libc::kevent(
                self.queue.as_raw_fd(),
                std::ptr::null(),
                0,
                event.as_mut_ptr(),
                1,
                &no_wait,
            )
        };
        if count < 0 {
            return Err(io::Error::last_os_error());
        }
        if count == 1 {
            let event = unsafe { event.assume_init() };
            if event.flags & libc::EV_ERROR != 0 {
                return Err(io::Error::from_raw_os_error(event.data as i32));
            }
            self.exited = event.fflags & libc::NOTE_EXIT != 0;
        }
        Ok(self.exited)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        process::Command,
        time::{Duration, Instant},
    };
    #[test]
    fn force_killed_owner_is_detected_and_exit_is_latched() {
        let mut child = Command::new("/bin/sleep").arg("30").spawn().unwrap();
        let mut watch = ProcessWatch::new(child.id(), unsafe { libc::getuid() }, None).unwrap();
        assert!(!watch.exited().unwrap());
        child.kill().unwrap();
        child.wait().unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        while !watch.exited().unwrap() {
            assert!(Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(watch.exited().unwrap());
    }
    #[test]
    fn rejects_wrong_user_and_reused_process_identity() {
        let pid = std::process::id();
        let uid = unsafe { libc::getuid() };
        assert!(ProcessWatch::new(pid, uid.wrapping_add(1), None).is_err());
        assert!(ProcessWatch::new(pid, uid, Some(0)).is_err());
        assert!(ProcessWatch::new(0, uid, None).is_err());
    }
    #[test]
    fn living_owner_needs_no_socket_or_traffic() {
        let pid = std::process::id();
        let uid = unsafe { libc::getuid() };
        let mut watch =
            ProcessWatch::new(pid, uid, Some(process_start(pid, uid).unwrap())).unwrap();
        for _ in 0..100 {
            assert!(!watch.exited().unwrap());
        }
    }
}
