#![cfg(target_os = "android")]

use jni::{
    objects::{JObject, JString},
    sys::{jboolean, jint, jlong},
    JNIEnv,
};
use rays_android_vpn::{BridgeHandle, Config, Status};
use std::{
    collections::HashMap,
    future::Future,
    net::{IpAddr, SocketAddr},
    sync::{
        atomic::{AtomicI64, Ordering},
        Mutex, OnceLock,
    },
    time::Duration,
};

static NEXT_SESSION: AtomicI64 = AtomicI64::new(1);
static SESSIONS: OnceLock<Mutex<HashMap<i64, SessionEntry>>> = OnceLock::new();

enum SessionEntry {
    Active(BridgeHandle),
    Stopping,
}

enum StopAction {
    Handle(BridgeHandle),
    Pending,
    Missing,
}

fn sessions() -> &'static Mutex<HashMap<i64, SessionEntry>> {
    SESSIONS.get_or_init(|| Mutex::new(HashMap::new()))
}

fn block_on<T>(future: impl Future<Output = T>) -> Result<T, String> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|error| error.to_string())?;
    Ok(runtime.block_on(future))
}

fn text(env: &mut JNIEnv<'_>, value: JString<'_>) -> Result<String, String> {
    env.get_string(&value)
        .map(|value| value.into())
        .map_err(|error| error.to_string())
}

fn fail(env: &mut JNIEnv<'_>, message: impl AsRef<str>) {
    let _ = env.throw_new("java/lang/IllegalStateException", message.as_ref());
}

#[no_mangle]
pub extern "system" fn Java_com_rays_connect_vpn_NativeBridge_start(
    mut env: JNIEnv<'_>,
    _object: JObject<'_>,
    fd: jint,
    socks: JString<'_>,
    dns: JString<'_>,
    ipv6: jboolean,
    mtu: jint,
) -> jlong {
    let result = (|| {
        // Duplicate the borrowed ParcelFileDescriptor before parsing. Kotlin
        // retains its original while active and closes it during stop or startup
        // failure cleanup; the native copy remains independently owned.
        let owned_fd = unsafe { crate::fd::duplicate_borrowed_fd(fd) }?;
        let socks: SocketAddr = text(&mut env, socks)?
            .parse()
            .map_err(|_| "invalid SOCKS address")?;
        let dns: IpAddr = text(&mut env, dns)?
            .parse()
            .map_err(|_| "invalid DNS resolver")?;
        if !(576..=9000).contains(&mtu) {
            return Err("invalid VPN MTU".to_string());
        }
        let config = Config {
            socks_addr: socks,
            dns_resolver: dns,
            ipv6_enabled: ipv6 != 0,
            mtu: mtu as u16,
        };
        let (owned_fd, config) = crate::fd::validate_owned_config(owned_fd, config)?;
        {
            let active = sessions()
                .lock()
                .map_err(|_| "VPN session lock poisoned".to_string())?
                .len();
            if active >= rays_android_vpn::MAX_SESSIONS {
                return Err("VPN bridge session limit reached".to_string());
            }
        }
        let mut handle =
            rays_android_vpn::start(owned_fd, config).map_err(|error| error.to_string())?;
        if let Err(error) = block_on(handle.wait_running(Duration::from_secs(8)))?
            .map_err(|error| error.to_string())
        {
            let _ = block_on(handle.stop());
            return Err(error);
        }
        let session = NEXT_SESSION.fetch_add(1, Ordering::Relaxed);
        let mut sessions = sessions()
            .lock()
            .map_err(|_| "VPN session lock poisoned".to_string())?;
        if sessions.len() >= rays_android_vpn::MAX_SESSIONS {
            drop(sessions);
            let _ = block_on(handle.stop());
            return Err("VPN bridge session limit reached".to_string());
        }
        sessions.insert(session, SessionEntry::Active(handle));
        Ok(session)
    })();
    match result {
        Ok(session) => session as jlong,
        Err(error) => {
            fail(&mut env, error);
            0
        }
    }
}

#[no_mangle]
pub extern "system" fn Java_com_rays_connect_vpn_NativeBridge_status(
    mut env: JNIEnv<'_>,
    _object: JObject<'_>,
    session: jlong,
) -> jint {
    let result = sessions()
        .lock()
        .map_err(|_| "VPN session lock poisoned".to_string())
        .map(|sessions| match sessions.get(&(session as i64)) {
            Some(SessionEntry::Active(handle)) => match handle.status() {
                Status::Starting => Some(0),
                Status::Running => Some(1),
                Status::Stopping => Some(2),
                Status::Stopped { .. } => Some(3),
                Status::Failed => Some(4),
            },
            Some(SessionEntry::Stopping) => Some(2),
            None => None,
        });
    match result {
        Ok(Some(code)) => code,
        Ok(None) => 4,
        Err(error) => {
            fail(&mut env, error);
            4
        }
    }
}

#[no_mangle]
pub extern "system" fn Java_com_rays_connect_vpn_NativeBridge_stop(
    mut env: JNIEnv<'_>,
    _object: JObject<'_>,
    session: jlong,
) -> jboolean {
    let action = {
        let result = sessions()
            .lock()
            .map_err(|_| "VPN session lock poisoned".to_string())
            .map(|mut sessions| match sessions.remove(&(session as i64)) {
                Some(SessionEntry::Active(handle)) => {
                    sessions.insert(session as i64, SessionEntry::Stopping);
                    StopAction::Handle(handle)
                }
                Some(SessionEntry::Stopping) => {
                    sessions.insert(session as i64, SessionEntry::Stopping);
                    StopAction::Pending
                }
                None => StopAction::Missing,
            });
        match result {
            Ok(action) => action,
            Err(error) => {
                fail(&mut env, error);
                return 0;
            }
        }
    };
    let mut handle = match action {
        StopAction::Handle(handle) => handle,
        StopAction::Pending => {
            fail(&mut env, "VPN bridge cleanup is already pending");
            return 0;
        }
        StopAction::Missing => return 1,
    };

    match block_on(handle.stop()) {
        Ok(Ok(_)) => {
            if let Ok(mut sessions) = sessions().lock() {
                sessions.remove(&(session as i64));
            }
            1
        }
        Ok(Err(error)) => {
            let joined = handle.is_joined();
            if let Ok(mut sessions) = sessions().lock() {
                if joined {
                    sessions.remove(&(session as i64));
                } else {
                    sessions.insert(session as i64, SessionEntry::Active(handle));
                }
            }
            fail(&mut env, error.to_string());
            0
        }
        Err(error) => {
            if let Ok(mut sessions) = sessions().lock() {
                sessions.insert(session as i64, SessionEntry::Active(handle));
            }
            fail(&mut env, error);
            0
        }
    }
}

pub(crate) fn force_link() {
    // Keep JNI entrypoints reachable in the final application cdylib.
    std::hint::black_box(Java_com_rays_connect_vpn_NativeBridge_start as *const ());
    std::hint::black_box(Java_com_rays_connect_vpn_NativeBridge_status as *const ());
    std::hint::black_box(Java_com_rays_connect_vpn_NativeBridge_stop as *const ());
}
