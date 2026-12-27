#![cfg_attr(target_os = "windows", windows_subsystem = "windows")]
#[cfg(windows)]
mod windows;

fn main() -> anyhow::Result<()> {
    #[cfg(windows)]
    {
        windows::entry()
    }
    #[cfg(not(windows))]
    {
        anyhow::bail!("This helper supports Windows only")
    }
}
