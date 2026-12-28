#![forbid(unsafe_code)]

fn main() -> std::process::ExitCode {
    let args: Vec<_> = std::env::args_os().collect();
    if args.len() == 2 && args[1] == "build-provenance" {
        println!("{} {} {} {} {}", env!("YRL_BUILD_COMMIT"), env!("YRL_BUILD_CLEAN"),
            env!("YRL_BUILD_TARGET"), env!("YRL_BUILD_LOCK_SHA256"), env!("CARGO_PKG_VERSION"));
        return std::process::ExitCode::SUCCESS;
    }
    #[cfg(target_os = "linux")]
    if args.len() == 2 && args[1] == "check-selection" {
        return match yrl::activation_lock::check_installed_coordinator_bootstrap() {
            Ok(()) => {
                println!("Signed coordinator selection checked. No process was started; admission remains unchanged.");
                std::process::ExitCode::SUCCESS
            }
            Err(_) => {
                eprintln!("Coordinator selection cannot be verified; managed startup denied.");
                std::process::ExitCode::from(78)
            }
        };
    }
    #[cfg(target_os = "linux")]
    if args.len() == 2 && args[1] == "check-layout" {
        return match yrl::activation_lock::check_installed_coordinator_layout() {
            Ok(()) => {
                println!("Existing protected layout checked. No state was created; admission remains unchanged.");
                std::process::ExitCode::SUCCESS
            }
            Err(_) => {
                eprintln!("Existing protected layout cannot be verified; managed startup denied.");
                std::process::ExitCode::from(78)
            }
        };
    }
    eprintln!("No activation command is available. Use check-selection or check-layout.");
    std::process::ExitCode::from(64)
}
