use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use clap::Parser;
use eframe::egui;
use homebase_desktop::app::App;
use homebase_desktop::connect::{self, Asked, Memory};
use homebase_desktop::remember::{self, Keychain};

/// A window onto a homebase gateway: providers, keys, balances, usage,
/// activity and the changes waiting for approval.
///
/// Started without a gateway to go to, it goes to the one it was last
/// connected to, else to one on this machine, and else it asks.
#[derive(Parser)]
#[command(name = "homebase-desktop", version)]
struct Cli {
    /// Admin socket of the gateway
    #[arg(long, env = "HOMEBASE_SOCKET", value_name = "PATH")]
    socket: Option<PathBuf>,
    /// Address of a gateway to reach over HTTP(S). Its client key is taken
    /// from HOMEBASE_TOKEN, else from the keychain if one was kept there
    #[arg(long, env = "HOMEBASE_URL", value_name = "URL")]
    url: Option<String>,
}

fn run() -> Result<(), String> {
    let cli = Cli::parse();
    let env = |name: &str| std::env::var(name).ok();
    let asked = Asked {
        socket: cli.socket,
        url: cli.url,
    };
    let memory = Memory {
        file: remember::file(&env),
        keys: Arc::new(Keychain),
    };
    let remembered = memory.file.as_deref().and_then(remember::load);
    let start = connect::start(&asked, &env, remembered);

    // Requests to the gateway run here, beside the thread that draws.
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .map_err(|e| format!("could not start: {e}"))?;
    let _inside = runtime.enter();

    // Drawn from packaging/icon/homebase.svg; shown where the system has no
    // icon of its own for the program, as in the Dock for a bare binary.
    let icon = eframe::icon_data::from_png_bytes(include_bytes!("../assets/icon.png"))
        .map_err(|e| format!("the window's icon could not be read: {e}"))?;
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("homebase")
            // The name of the desktop entry the Linux packages install, so
            // that the window is filed under it.
            .with_app_id("homebase-desktop")
            .with_icon(icon)
            .with_inner_size([1120.0, 720.0])
            .with_min_inner_size([760.0, 440.0]),
        ..Default::default()
    };
    eframe::run_native(
        "homebase",
        options,
        Box::new(move |creation| Ok(Box::new(App::start(&creation.egui_ctx, start, memory)))),
    )
    .map_err(|e| format!("the window could not be opened: {e}"))
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("homebase-desktop: {error}");
            ExitCode::FAILURE
        }
    }
}
