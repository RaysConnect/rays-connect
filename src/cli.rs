use clap::{Parser, Subcommand, ValueEnum};

#[derive(Clone, Copy, Debug, ValueEnum, Default)]
pub enum LatencyProfile {
    #[default]
    Auto,
    Low,
    High,
    /// Xray / multi-user proxy: larger cwnd, deferred bulk ACKs, hot-stream scaling.
    Throughput,
    /// Match pingtunnel SOCKS throughput: 888-byte frames, cwnd 4096+, piggyback ACKs.
    #[value(name = "pingtunnel")]
    Pingtunnel,
}

#[derive(Parser)]
#[command(author, version, about)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Subcommand)]
pub enum Command {
    Server {
        /// IP address to listen on (e.g. 0.0.0.0)
        #[arg(short, long)]
        listen: String,

        /// Optional encryption passphrase.
        /// When provided, all ICMP frame payloads are encrypted with
        /// ChaCha20-Poly1305 and padded with random bytes.
        /// Must be identical on both server and client.
        #[arg(short = 'k', long, value_name = "PASSPHRASE")]
        key: Option<String>,

        /// RTT timer profile: auto (measure path), low, high, or throughput (Xray proxy).
        #[arg(long, value_enum, default_value_t = LatencyProfile::Auto)]
        profile: LatencyProfile,
    },

    Client {
        /// Server IP address
        #[arg(short, long)]
        server: String,

        /// Local address to expose as a SOCKS5 proxy
        #[arg(long, default_value = "127.0.0.1:1080")]
        socks5_listen: String,

        /// Optional encryption passphrase.
        /// When provided, all ICMP frame payloads are encrypted with
        /// ChaCha20-Poly1305 and padded with random bytes.
        /// Must be identical on both server and client.
        #[arg(short = 'k', long, value_name = "PASSPHRASE")]
        key: Option<String>,

        /// RTT timer profile: auto, low, high, throughput, or pingtunnel.
        #[arg(long, value_enum, default_value_t = LatencyProfile::Auto)]
        profile: LatencyProfile,

        /// Skip active path probe at startup (use compile-time defaults).
        #[arg(long)]
        no_path_probe: bool,
    },
}
