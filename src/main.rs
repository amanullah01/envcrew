use std::process::ExitCode;

use anstream::eprintln;
use clap::Parser;
use envcrew::cli::Cli;
use owo_colors::OwoColorize;

fn main() -> ExitCode {
    let cli = Cli::parse();
    match envcrew::run(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            let mut chain = err.chain();
            if let Some(top) = chain.next() {
                eprintln!("{} {top}", "error:".red().bold());
            }
            for cause in chain {
                eprintln!("  {} {cause}", "caused by:".yellow());
            }
            ExitCode::FAILURE
        }
    }
}
