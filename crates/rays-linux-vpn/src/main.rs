#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
#[tokio::main]
async fn main() {
    if let Err(error) = linux::run().await {
        println!(
            "{}",
            serde_json::json!({"state":"failed", "error":error.to_string()})
        );
        std::process::exit(1);
    }
}
#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("Linux only");
}
