use std::path::PathBuf;
use std::process::ExitCode;

use clap::Parser;
use eframe::egui;
use homebase_client::Client;
use homebase_desktop::app::App;
use homebase_desktop::connect::{self, Asked};

/// A window onto a homebase gateway: providers, balances, usage, activity
/// and the changes waiting for approval. It only reads.
#[derive(Parser)]
#[command(name = "homebase-desktop", version)]
struct Cli {
    /// Admin socket of the gateway; by default the one found on this machine
    #[arg(long, env = "HOMEBASE_SOCKET", value_name = "PATH")]
    socket: Option<PathBuf>,
    /// Address of a gateway to reach over HTTP(S), with its client key in
    /// HOMEBASE_TOKEN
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
    let endpoint = connect::endpoint(&asked, &env)?;
    let client = Client::new(endpoint).map_err(|e| e.to_string())?;

    // Requests to the gateway run here, beside the thread that draws.
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .map_err(|e| format!("could not start: {e}"))?;
    let _inside = runtime.enter();

    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("homebase")
            .with_inner_size([1120.0, 720.0])
            .with_min_inner_size([760.0, 440.0]),
        ..Default::default()
    };
    eframe::run_native(
        "homebase",
        options,
        Box::new(move |creation| Ok(Box::new(App::new(&creation.egui_ctx, client)))),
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
