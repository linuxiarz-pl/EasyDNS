//! `ezone` / `easyzone` - zone file validation (named-checkzone).
use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};

use crate::common::*;

#[derive(Parser, Debug)]
#[command(name = "ezone", version = VERSION, about = "EasyZone - validate zone files")]
pub struct Args {
    #[command(subcommand)]
    pub cmd: Cmd,
    #[arg(long, global = true)]
    pub json: bool,
}

#[derive(Subcommand, Debug)]
pub enum Cmd {
    /// Check one zone file
    Check {
        file: PathBuf,
        #[arg(short, long)]
        origin: String,
    },
    /// Check all primary zones of a configuration
    Validate {
        #[arg(long)]
        all: bool,
        #[arg(short, long, default_value = "/etc/easydns/config.yaml")]
        config: PathBuf,
    },
    /// Print a zone in canonical sorted form
    Canonical {
        file: PathBuf,
        #[arg(short, long)]
        origin: String,
    },
}

fn report(findings: &[dns_server::check::Finding], json: bool) -> ExitCode {
    let errors = findings.iter().filter(|f| f.severity == "error").count();
    if json {
        print_structured(&serde_json::to_value(findings).unwrap_or_default(), false);
    } else {
        for f in findings {
            println!("{f}");
        }
        println!("{}", if errors == 0 { "OK" } else { "FAILED" });
    }
    if errors == 0 { ExitCode::SUCCESS } else { ExitCode::from(1) }
}

pub fn main() -> ExitCode {
    let a = Args::parse();
    match a.cmd {
        Cmd::Check { file, origin } => report(&dns_server::check::check_zone_file(&file, &origin), a.json),
        Cmd::Validate { config, .. } => match dns_config::Config::load(&config) {
            Ok(cfg) => {
                let mut f = Vec::new();
                for z in cfg.zones.iter().filter(|z| z.zone_type == dns_config::ZoneType::Primary) {
                    if let Some(file) = &z.file {
                        f.extend(dns_server::check::check_zone_file(&cfg.resolve_path(file), &z.name));
                    }
                }
                report(&f, a.json)
            }
            Err(e) => fail("ezone", EXIT_USAGE, e),
        },
        Cmd::Canonical { file, origin } => {
            let o = match name_arg(&origin) {
                Ok(o) => o,
                Err(e) => return fail("ezone", EXIT_USAGE, e),
            };
            match dns_core::zonefile::parse_file(&file, &o) {
                Ok(r) => {
                    print!("{}", dns_core::zonefile::emit(&o, &r));
                    ExitCode::SUCCESS
                }
                Err(e) => fail("ezone", 1, e),
            }
        }
    }
}
