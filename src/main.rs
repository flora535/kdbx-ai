mod chrome;
mod cli;
mod homebrew;
mod install;
mod setup;
mod tui;
mod util;
mod vaults;

fn main() {
    if let Err(error) = cli::run() {
        eprintln!("{error}");
        std::process::exit(1);
    }
}
