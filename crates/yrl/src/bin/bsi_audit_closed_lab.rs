#[cfg(target_os = "linux")]
fn main() -> anyhow::Result<()> {
    yrl::installed_audit_lab::entry()
}

#[cfg(not(target_os = "linux"))]
fn main() {
    std::process::exit(64);
}
