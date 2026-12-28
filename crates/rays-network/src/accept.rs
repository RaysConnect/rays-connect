use std::{future::Future, io, time::Duration};

/// A pending client can reset before accept completes. Keep the listener
/// and its existing streams alive. Bound retries for persistent OS errors.
pub(crate) async fn retry<T, F: Future<Output = io::Result<T>>>(
    mut accept: impl FnMut() -> F,
) -> io::Result<T> {
    let mut backoff = Duration::from_millis(10);
    loop {
        match accept().await {
            Err(error) => {
                use io::ErrorKind::*;
                if matches!(error.kind(), InvalidInput | NotConnected | Unsupported) {
                    return Err(error);
                }
                crate::diagnostics::record(0, "listener_accept_retry");
                tokio::time::sleep(backoff).await;
                backoff = (backoff * 2).min(Duration::from_secs(1));
            }
            ok => return ok,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn accepts_after_resets_and_resource_pressure() {
        let mut errors = [
            io::ErrorKind::ConnectionReset,
            io::ErrorKind::ConnectionAborted,
            io::ErrorKind::OutOfMemory,
        ]
        .into_iter();
        let result = retry(|| {
            std::future::ready(match errors.next() {
                Some(kind) => Err(kind.into()),
                None => Ok(42),
            })
        })
        .await;
        assert_eq!(result.unwrap(), 42);
    }

    #[tokio::test]
    async fn invalid_listener_does_not_spin() {
        let result =
            retry(|| std::future::ready(Err::<(), _>(io::ErrorKind::InvalidInput.into()))).await;
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::InvalidInput);
    }
}
