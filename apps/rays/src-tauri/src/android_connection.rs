//! Process-owned transport. A TileService can load this without creating a WebView.
//! The separate connection process owns the handle. The UI reads status over private IPC.
use super::*;
use jni::{
    objects::{JObject, JString},
    sys::jstring,
    JNIEnv,
};
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::OnceLock;
static CANCELLED: AtomicI64 = AtomicI64::new(0);

#[no_mangle]
pub extern "system" fn Java_com_rays_connect_vpn_NativeBridge_cancelStart(
    _: JNIEnv<'_>,
    _: JObject<'_>,
    generation: jni::sys::jlong,
) {
    CANCELLED.fetch_max(generation, Ordering::AcqRel);
}

#[no_mangle]
pub extern "system" fn Java_com_rays_connect_vpn_NativeBridge_clientStatus(
    mut env: JNIEnv<'_>,
    _: JObject<'_>,
) -> jstring {
    let value = runtime().block_on(async {
        let shared = inner();
        let Ok(current) = shared.try_lock() else {
            return "{\"state\":\"measuring\"}".into();
        };
        let status: UiConnectionStatus = current
            .handle
            .as_ref()
            .map(|h| h.status.borrow().clone())
            .unwrap_or_default()
            .into();
        serde_json::to_string(&status).unwrap_or_else(|_| "{\"state\":\"disconnected\"}".into())
    });
    env.new_string(value)
        .map(|s| s.into_raw())
        .unwrap_or(std::ptr::null_mut())
}

#[no_mangle]
pub extern "system" fn Java_com_rays_connect_vpn_NativeBridge_clientRunning(
    _: JNIEnv<'_>,
    _: JObject<'_>,
) -> jni::sys::jboolean {
    runtime().block_on(async {
        inner()
            .lock()
            .await
            .handle
            .as_ref()
            .is_some_and(|handle| handle.status.borrow().state != "disconnected")
            as jni::sys::jboolean
    })
}

pub(super) fn inner() -> Arc<Mutex<ClientInner>> {
    static INNER: OnceLock<Arc<Mutex<ClientInner>>> = OnceLock::new();
    INNER.get_or_init(Default::default).clone()
}

fn runtime() -> &'static tokio::runtime::Runtime {
    static RUNTIME: OnceLock<tokio::runtime::Runtime> = OnceLock::new();
    RUNTIME.get_or_init(|| {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .thread_name("rays-transport")
            .build()
            .expect("create Android transport runtime")
    })
}

#[no_mangle]
pub extern "system" fn Java_com_rays_connect_vpn_NativeBridge_startClient(
    mut env: JNIEnv<'_>,
    _: JObject<'_>,
    directory: JString<'_>,
    generation: jni::sys::jlong,
) -> jstring {
    let result = (|| -> Result<String, String> {
        let directory: String = env
            .get_string(&directory)
            .map_err(|e| e.to_string())?
            .into();
        let directory = std::path::PathBuf::from(directory);
        let state = ClientState { inner: inner() };
        runtime().block_on(async {
            if CANCELLED.load(Ordering::Acquire) >= generation {
                return Err("Connection cancelled".into());
            }
            let mut current = state.inner.lock().await;
            if current.handle.is_none() {
                let profile =
                    read_enrolled_profile(&directory.join("enrolled-client/profile.json"))?
                        .ok_or("Open Rays Connect and import a profile first")?;
                current.profile = Some(Arc::new(profile));
                current.profile_persisted = true;
            }
            drop(current);
            let prefs = read_client_preferences_at(&client_preferences_path_at(&directory)?)?;
            connect_client_at(&state, &directory).await?;
            // Listener readiness alone is insufficient: wait for transport selection.
            tokio::time::timeout(std::time::Duration::from_secs(60), async {
                loop {
                    if CANCELLED.load(Ordering::Acquire) >= generation {
                        return Err("Connection cancelled".into());
                    }
                    let current = state.inner.lock().await;
                    let status = current
                        .handle
                        .as_ref()
                        .ok_or("Connection stopped")?
                        .status
                        .borrow()
                        .clone();
                    drop(current);
                    match status.state.as_str() {
                        "ready" | "connected" | "connected_udp" | "connected_direct" => {
                            return Ok::<(), String>(())
                        }
                        "disconnected" => return Err("Transport could not connect".into()),
                        _ => tokio::time::sleep(std::time::Duration::from_millis(100)).await,
                    }
                }
            })
            .await
            .map_err(|_| "Connection timed out")??;
            serde_json::to_string(&prefs).map_err(|e| e.to_string())
        })
    })();
    match result {
        Ok(value) => env
            .new_string(value)
            .map(|s| s.into_raw())
            .unwrap_or(std::ptr::null_mut()),
        Err(error) => {
            let _ = env.throw_new("java/lang/IllegalStateException", error);
            std::ptr::null_mut()
        }
    }
}

#[no_mangle]
pub extern "system" fn Java_com_rays_connect_vpn_NativeBridge_stopClient(
    mut env: JNIEnv<'_>,
    _: JObject<'_>,
) {
    let result = runtime().block_on(async {
        // Keep the lock until stop completes so a UI start cannot overlap teardown.
        let shared = inner();
        let mut current = shared.lock().await;
        if let Some(handle) = current.handle.take() {
            handle.stop().await.map_err(|e| e.to_string())?;
        }
        current.active_server = None;
        Ok::<(), String>(())
    });
    if let Err(error) = result {
        let _ = env.throw_new("java/lang/IllegalStateException", error);
    }
}
