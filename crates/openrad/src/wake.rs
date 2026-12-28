//! Coalesced local notifications for socket/queue waits. No network bytes.
#[cfg(target_os = "linux")]
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
#[cfg(target_os = "macos")]
use std::{
    io::{Read, Write},
    os::{fd::AsRawFd, unix::net::UnixStream},
};
#[cfg(windows)]
use std::os::windows::io::{AsRawHandle, OwnedHandle};
#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
use std::sync::{Condvar, Mutex, PoisonError};
use std::{
    io,
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};

#[cfg(windows)]
pub(crate) type WaitSource = std::os::windows::io::RawHandle;
#[cfg(not(windows))]
pub(crate) type WaitSource = i32;

pub(crate) struct Wake {
    pending: AtomicBool,
    #[cfg(target_os = "linux")]
    fd: OwnedFd,
    /// macOS has no eventfd: a byte written to the second arrives at the first.
    #[cfg(target_os = "macos")]
    pair: (UnixStream, UnixStream),
    #[cfg(windows)]
    event: OwnedHandle,
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    parked: (Mutex<()>, Condvar),
}
impl Wake {
    pub fn new() -> io::Result<Self> {
        #[cfg(target_os = "linux")]
        let fd = {
            // SAFETY: eventfd takes no pointers; OwnedFd closes it exactly once.
            let raw = unsafe { libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC) };
            if raw < 0 {
                return Err(io::Error::last_os_error());
            }
            unsafe { OwnedFd::from_raw_fd(raw) }
        };
        #[cfg(target_os = "macos")]
        let pair = {
            let pair = UnixStream::pair()?;
            pair.0.set_nonblocking(true)?;
            pair.1.set_nonblocking(true)?;
            pair
        };
        Ok(Self {
            pending: AtomicBool::new(false),
            #[cfg(target_os = "linux")]
            fd,
            #[cfg(target_os = "macos")]
            pair,
            #[cfg(windows)]
            event: crate::windows_io::event()?,
            #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
            parked: (Mutex::new(()), Condvar::new()),
        })
    }
    /// Publish the queue item or cancellation flag before calling this method.
    pub fn notify(&self) {
        // Packet batches often share one already-pending notification. Avoid a
        // contended read/modify/write for every producer in that common case.
        if self.pending.load(Ordering::Acquire) || self.pending.swap(true, Ordering::AcqRel) {
            return;
        }
        #[cfg(target_os = "linux")]
        {
            let value = 1u64;
            loop {
                // SAFETY: the pointer describes an initialized eight-byte value.
                let result =
                    unsafe { libc::write(self.fd.as_raw_fd(), (&value as *const u64).cast(), 8) };
                if result >= 0 || io::Error::last_os_error().kind() != io::ErrorKind::Interrupted {
                    break;
                }
            }
        }
        // A full pipe is a notification too.
        #[cfg(target_os = "macos")]
        while matches!((&self.pair.1).write(&[1]), Err(e) if e.kind() == io::ErrorKind::Interrupted)
        {}
        #[cfg(windows)]
        {
            // SAFETY: owned manual-reset event remains live for this call.
            unsafe {
                windows_sys::Win32::System::Threading::SetEvent(self.event.as_raw_handle());
            }
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
        {
            let _guard = self.parked.0.lock().unwrap_or_else(PoisonError::into_inner);
            self.parked.1.notify_one();
        }
    }
    /// Clear before checking queues. A racing notification remains pending even
    /// if its eventfd write is drained here, so wait never loses the wakeup.
    pub fn clear(&self) {
        self.pending.store(false, Ordering::Release);
        #[cfg(target_os = "linux")]
        {
            let mut value = 0u64;
            loop {
                // SAFETY: the pointer describes a writable eight-byte value.
                let result =
                    unsafe { libc::read(self.fd.as_raw_fd(), (&mut value as *mut u64).cast(), 8) };
                if result >= 0 || io::Error::last_os_error().kind() != io::ErrorKind::Interrupted {
                    break;
                }
            }
        }
        #[cfg(target_os = "macos")]
        {
            let mut bytes = [0; 64];
            loop {
                match (&self.pair.0).read(&mut bytes) {
                    Ok(n) if n > 0 => {}
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                    _ => break,
                }
            }
        }
        #[cfg(windows)]
        unsafe {
            windows_sys::Win32::System::Threading::ResetEvent(self.event.as_raw_handle());
        }
    }
    pub fn is_pending(&self) -> bool {
        self.pending.load(Ordering::Acquire)
    }
    /// Wait for the local notification and, optionally, a socket/TAP descriptor.
    /// Returns true only for network/interface readiness; local work wakes false.
    pub fn wait(&self, network_fd: Option<WaitSource>, timeout: Duration) -> io::Result<bool> {
        if self.is_pending() {
            return Ok(false);
        }
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        {
            #[cfg(target_os = "linux")]
            let own = self.fd.as_raw_fd();
            #[cfg(target_os = "macos")]
            let own = self.pair.0.as_raw_fd();
            let mut fds = [
                libc::pollfd {
                    fd: own,
                    events: libc::POLLIN,
                    revents: 0,
                },
                libc::pollfd {
                    fd: network_fd.unwrap_or(-1),
                    events: libc::POLLIN,
                    revents: 0,
                },
            ];
            let millis = timeout.as_nanos().div_ceil(1_000_000).min(i32::MAX as u128) as i32;
            // SAFETY: fds is a live array of the supplied length.
            let result = unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as _, millis) };
            if result < 0 {
                let error = io::Error::last_os_error();
                if error.kind() != io::ErrorKind::Interrupted {
                    return Err(error);
                }
            }
            Ok(fds[1].revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) != 0)
        }
        #[cfg(windows)]
        {
            use windows_sys::Win32::{
                Foundation::{WAIT_OBJECT_0, WAIT_TIMEOUT},
                System::Threading::WaitForMultipleObjects,
            };
            let handles = [
                self.event.as_raw_handle(),
                network_fd.unwrap_or(self.event.as_raw_handle()),
            ];
            let count = if network_fd.is_some() { 2 } else { 1 };
            let milliseconds = timeout
                .as_nanos()
                .div_ceil(1_000_000)
                .min((u32::MAX - 1) as u128) as u32;
            // SAFETY: all handles stay alive throughout this bounded wait.
            let result =
                unsafe { WaitForMultipleObjects(count, handles.as_ptr(), 0, milliseconds) };
            if result == WAIT_OBJECT_0 + 1 {
                Ok(true)
            } else if result == WAIT_OBJECT_0 || result == WAIT_TIMEOUT {
                Ok(false)
            } else {
                Err(io::Error::last_os_error())
            }
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
        {
            let _ = network_fd;
            let guard = self.parked.0.lock().unwrap_or_else(PoisonError::into_inner);
            if !self.is_pending() {
                drop(
                    self.parked
                        .1
                        .wait_timeout(guard, timeout)
                        .unwrap_or_else(PoisonError::into_inner),
                );
            }
            Ok(false)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        sync::{atomic::AtomicUsize, Arc},
        thread,
        time::Instant,
    };

    #[test]
    fn queued_and_racing_notifications_do_not_get_lost() {
        let wake = Arc::new(Wake::new().unwrap());
        let count = Arc::new(AtomicUsize::new(0));
        let (signal, produced) = (wake.clone(), count.clone());
        let worker = thread::spawn(move || {
            for n in 1..=20_000 {
                produced.store(n, Ordering::Release);
                signal.notify();
                if n % 16 == 0 {
                    thread::yield_now();
                }
            }
        });
        // Far longer than a busy machine keeps the producer waiting, so only a
        // lost notification makes a wait last this long.
        let patience = Duration::from_secs(10);
        loop {
            wake.clear();
            if count.load(Ordering::Acquire) == 20_000 {
                break;
            }
            let start = Instant::now();
            wake.wait(None, patience).unwrap();
            assert!(start.elapsed() < patience, "lost a producer notification");
        }
        worker.join().unwrap();
        wake.clear();
        wake.notify();
        let start = Instant::now();
        assert!(!wake.wait(None, Duration::from_secs(1)).unwrap());
        assert!(start.elapsed() < Duration::from_millis(500));
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn queue_notification_and_socket_readiness_wake_the_same_wait() {
        use std::net::UdpSocket;
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        let remote = UdpSocket::bind("127.0.0.1:0").unwrap();
        let wake = Arc::new(Wake::new().unwrap());
        let signal = wake.clone();
        let worker = thread::spawn(move || {
            thread::sleep(Duration::from_millis(20));
            signal.notify();
        });
        assert!(!wake
            .wait(Some(socket.as_raw_fd()), Duration::from_secs(1))
            .unwrap());
        worker.join().unwrap();
        wake.clear();
        remote
            .send_to(b"unchanged", socket.local_addr().unwrap())
            .unwrap();
        assert!(wake
            .wait(Some(socket.as_raw_fd()), Duration::from_secs(1))
            .unwrap());
        let mut bytes = [0; 16];
        let len = socket.recv(&mut bytes).unwrap();
        assert_eq!(&bytes[..len], b"unchanged");
    }
}
