//! Qualification harness: same client engine and physical egress path as the Linux desktop app.
#[cfg(target_os = "linux")]
#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let args: Vec<String> = std::env::args().collect();
    assert!(
        args.len() >= 4,
        "usage: linux_vpn_probe PROFILE INTERFACE DNS [DNS...]"
    );
    rays_network::mac_egress::set_context(Some(rays_network::mac_egress::Context {
        interface: args[2].clone(),
        dns_servers: args[3..]
            .iter()
            .map(|v| v.parse())
            .collect::<Result<_, _>>()?,
    }))?;
    let profile = rays_network::Profile::parse(&std::fs::read_to_string(&args[1])?)?;
    let handle = rays_network::client::start(profile, "127.0.0.1:1080".parse()?).await?;
    println!("Linux qualification proxy ready");
    tokio::signal::ctrl_c().await?;
    handle.stop().await?;
    Ok(())
}
#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("Linux qualification only");
}
