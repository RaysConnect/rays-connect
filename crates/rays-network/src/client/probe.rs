//! Explicit transport survey. Use the actual authenticated carrier and, when
//! requested, a real HTTPS request through the selected endpoint and exit.
use super::*;
use crate::{health::ExitCheck, Transport};
use futures_util::{stream, StreamExt};

#[derive(Clone)]
pub struct ProbeOptions {
    /// Only an explicit user request may include alternatives to a manual pin.
    pub all: bool,
    pub samples: u8,
    /// Per operation. A failed initial negotiation is never retried in this run.
    pub timeout: Duration,
    pub check: Option<ExitCheck>,
    /// Opt-in, serial HTTPS downloads. Only an exact byte count qualifies.
    pub download: Option<(String, usize)>,
}

impl Default for ProbeOptions {
    fn default() -> Self {
        Self {
            all: false,
            samples: 3,
            timeout: Duration::from_secs(8),
            check: None,
            download: None,
        }
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct ProbeReport {
    pub selected: Option<String>,
    pub measurements: Vec<TransportMeasurement>,
}

#[derive(Clone, Debug, Serialize)]
pub struct TransportMeasurement {
    pub id: String,
    pub transport: Transport,
    pub cold_ms: Option<u64>,
    pub median_ms: Option<u64>,
    pub p95_ms: Option<u64>,
    pub exit_ms: Option<u64>,
    pub download_ms: Option<u64>,
    pub download_mbps: Option<f64>,
    pub samples: u8,
    pub successful: u8,
    pub failure: Option<&'static str>,
}

impl TransportMeasurement {
    fn rank(&self) -> (bool, u64, u64) {
        let median = self.median_ms.unwrap_or(u64::MAX);
        let tail = self.p95_ms.unwrap_or(u64::MAX);
        let score = median.saturating_add(tail.saturating_sub(median) / 2);
        let total = score
            .saturating_add(self.exit_ms.unwrap_or(0))
            .saturating_add(self.download_ms.unwrap_or(0));
        (
            self.transport.is_polling(),
            total,
            self.cold_ms.unwrap_or(u64::MAX),
        )
    }
}

/// Survey only the endpoints in the current, validated policy. Results never
/// contain URLs, certificates, access tokens, private keys or raw network errors.
pub async fn probe_transports(profile: &Profile, options: ProbeOptions) -> Result<ProbeReport> {
    profile.validate()?;
    profile.ensure_policy_current()?;
    ensure!((1..=8).contains(&options.samples), "expected 1..=8 samples");
    ensure!(
        (Duration::from_millis(100)..=Duration::from_secs(20)).contains(&options.timeout),
        "invalid probe timeout"
    );
    let download = options
        .download
        .as_ref()
        .map(|(url, bytes)| ExitCheck::download(url, *bytes).map(|test| (test, *bytes)))
        .transpose()?;
    let endpoints = profile.endpoints.iter().filter(|e| {
        options.all
            || profile
                .manual_endpoint
                .as_ref()
                .is_none_or(|id| id == &e.id)
    });
    let jobs = endpoints
        .map(|endpoint| measure(profile, endpoint, &options))
        .collect::<Vec<_>>();
    let mut measurements: Vec<_> = stream::iter(jobs).buffer_unordered(4).collect().await;
    measurements.sort_by_key(|m| profile.endpoints.iter().position(|e| e.id == m.id));
    if let Some((check, bytes)) = download {
        // Keep the latency survey free of our own download traffic. Give
        // each eligible carrier the full link, one at a time, on a fresh
        // authenticated session. A failed transfer cannot win a speed test.
        for result in measurements.iter_mut().filter(|row| row.failure.is_none()) {
            profile.ensure_policy_current()?;
            let endpoint = profile
                .endpoints
                .iter()
                .find(|e| e.id == result.id)
                .ok_or_else(|| anyhow!("endpoint removed during test"))?;
            let mut pinned = profile.clone();
            pinned.manual_endpoint = Some(result.id.clone());
            let cancel = CancellationToken::new();
            let _stop = cancel.clone().drop_guard();
            let pool = Arc::new(CarrierPool::new(cancel));
            let transfer = async {
                ping(&pinned, endpoint, &pool).await?;
                check_exit(pinned, pool, &check, options.timeout).await
            };
            match timeout(options.timeout, transfer).await {
                Ok(Ok(duration)) => {
                    result.download_ms = Some(millis(duration));
                    let mbps = bytes as f64 * 8.0 / duration.as_micros().max(1) as f64;
                    result.download_mbps = Some((mbps * 100.0).round() / 100.0);
                }
                _ => result.failure = Some("download_failed"),
            }
        }
    }
    profile.ensure_policy_current()?;
    // A cold handshake alone says nothing about whether the far side can
    // forward traffic. Never select a candidate that failed the requested check.
    let selected = measurements
        .iter()
        .filter(|m| m.failure.is_none())
        .min_by_key(|m| m.rank())
        .map(|m| m.id.clone());
    Ok(ProbeReport {
        selected,
        measurements,
    })
}

async fn ping(profile: &Profile, endpoint: &Endpoint, pool: &CarrierPool) -> Result<u64> {
    let start = Instant::now();
    let mut session = pool.session_at(profile, endpoint, 0).await?;
    session.send(&Frame::Probe).await?;
    ensure!(
        matches!(session.recv().await?, Frame::Pong),
        "probe rejected"
    );
    Ok(millis(start.elapsed()))
}

fn millis(duration: Duration) -> u64 {
    duration.as_micros().div_ceil(1000) as u64
}

async fn measure(
    profile: &Profile,
    endpoint: &Endpoint,
    options: &ProbeOptions,
) -> TransportMeasurement {
    let mut result = TransportMeasurement {
        id: endpoint.id.clone(),
        transport: endpoint.transport,
        cold_ms: None,
        median_ms: None,
        p95_ms: None,
        exit_ms: None,
        download_ms: None,
        download_mbps: None,
        samples: options.samples,
        successful: 0,
        failure: None,
    };
    let mut pinned = profile.clone();
    pinned.manual_endpoint = Some(endpoint.id.clone());
    let cancel = CancellationToken::new();
    let _stop = cancel.clone().drop_guard();
    let pool = Arc::new(CarrierPool::new(cancel));
    match timeout(options.timeout, ping(&pinned, endpoint, &pool)).await {
        Ok(Ok(ms)) => result.cold_ms = Some(ms),
        Ok(Err(_)) => result.failure = Some("unreachable"),
        Err(_) => result.failure = Some("timeout"),
    }
    if result.failure.is_some() {
        return result;
    }
    let mut latencies = Vec::new();
    for _ in 0..options.samples {
        if let Ok(Ok(ms)) = timeout(options.timeout, ping(&pinned, endpoint, &pool)).await {
            latencies.push(ms);
        } else {
            // Avoid repeated long waits on a broken carrier.
            break;
        }
    }
    result.successful = latencies.len() as u8;
    // The survey stops at the first missed reply. A previous majority does
    // not make a carrier that just stopped responding safe to pin.
    if result.successful != options.samples {
        result.failure = Some("unstable");
        return result;
    }
    latencies.sort_unstable();
    result.median_ms =
        Some((latencies[(latencies.len() - 1) / 2] + latencies[latencies.len() / 2]).div_ceil(2));
    result.p95_ms = latencies.last().copied(); // nearest rank for at most 8 samples
    if let Some(check) = &options.check {
        match timeout(
            options.timeout,
            check_exit(pinned, pool, check, options.timeout),
        )
        .await
        {
            Ok(Ok(duration)) => result.exit_ms = Some(millis(duration)),
            _ => result.failure = Some("exit_failed"),
        }
    }
    result
}

// A one-connection loopback adapter reuses the measured pool. It is scoped
// to this future, has no direct routes, and is dropped on timeout or cancellation.
async fn check_exit(
    profile: Profile,
    pool: Arc<CarrierPool>,
    check: &ExitCheck,
    budget: Duration,
) -> Result<Duration> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let request = check.through(listener.local_addr()?, budget);
    tokio::pin!(request);
    let serve = async move {
        let (socket, _) = listener.accept().await?;
        drop(listener);
        let (_, profiles) = watch::channel(Arc::new(profile));
        let (status, _) = watch::channel(ClientStatus::default());
        serve_socks(
            socket,
            profiles,
            status,
            Arc::new(RoutingRules::default()),
            pool,
            Arc::new(Semaphore::new(8)),
            Some(check),
        )
        .await
    };
    tokio::select! {
        result = &mut request => result,
        result = serve => { result?; request.await }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn score_includes_transfer_only_when_requested_and_favors_streaming() {
        let mut a = TransportMeasurement {
            id: "a".into(),
            transport: Transport::Tls3,
            samples: 3,
            successful: 3,
            cold_ms: Some(200),
            median_ms: Some(30),
            p95_ms: Some(34),
            exit_ms: Some(200),
            download_ms: None,
            download_mbps: None,
            failure: None,
        };
        let mut b = TransportMeasurement {
            id: "b".into(),
            transport: Transport::Http2Connect,
            median_ms: Some(45),
            p95_ms: Some(50),
            ..a.clone()
        };
        assert!(a.rank() < b.rank());
        a.download_ms = Some(2500);
        b.download_ms = Some(900);
        assert!(b.rank() < a.rank());
        b.transport = Transport::HttpsPolling;
        assert!(a.rank() < b.rank());
    }
}
