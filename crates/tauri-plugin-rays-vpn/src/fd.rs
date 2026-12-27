#[cfg(any(target_os = "android", test))]
use std::os::fd::OwnedFd;

/// Duplicate a descriptor borrowed from Android's ParcelFileDescriptor.
///
/// Duplicating instead of taking ownership lets the service retain its original
/// descriptor for the VPN lifetime while the bridge owns an independent copy.
///
/// # Safety
/// `fd` must be a valid descriptor that remains open for the duration of this
/// call.
#[cfg(any(target_os = "android", test))]
pub(crate) unsafe fn duplicate_borrowed_fd(fd: i32) -> Result<OwnedFd, String> {
    if fd < 0 {
        return Err("invalid VPN descriptor".into());
    }
    // SAFETY: upheld by this function's caller contract; fcntl returns a new
    // uniquely owned descriptor which is adopted below.
    let duplicate = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 0) };
    if duplicate < 0 {
        return Err(std::io::Error::last_os_error().to_string());
    }
    // SAFETY: `duplicate` is a fresh descriptor returned by fcntl.
    Ok(unsafe { OwnedFd::from_raw_fd(duplicate) })
}

#[cfg(any(target_os = "android", test))]
pub(crate) fn validate_owned_config(
    fd: OwnedFd,
    config: rays_android_vpn::Config,
) -> Result<(OwnedFd, rays_android_vpn::Config), String> {
    config.validate().map_err(|error| error.to_string())?;
    Ok((fd, config))
}

#[cfg(any(target_os = "android", test))]
use std::os::fd::FromRawFd;

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::fd::AsRawFd;

    #[test]
    fn duplicate_closes_when_validation_fails_and_original_remains_owned_by_caller() {
        let (device, mut peer) = std::os::unix::net::UnixStream::pair().unwrap();
        let raw = device.as_raw_fd();
        let owned = unsafe { duplicate_borrowed_fd(raw) }.unwrap();
        let invalid_config = "127.0.0.1:1080".parse::<std::net::SocketAddr>().unwrap();
        let config = rays_android_vpn::Config {
            socks_addr: invalid_config,
            dns_resolver: "0.0.0.0".parse().unwrap(),
            ipv6_enabled: false,
            mtu: 1500,
        };
        assert!(validate_owned_config(owned, config).is_err());
        assert!(unsafe { libc::fcntl(raw, libc::F_GETFD) } >= 0);

        drop(device);
        peer.set_nonblocking(true).unwrap();
        let mut byte = [0_u8; 1];
        assert_eq!(std::io::Read::read(&mut peer, &mut byte).unwrap(), 0);
    }
}
