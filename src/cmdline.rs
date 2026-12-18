#![allow(
    clippy::doc_markdown,
    clippy::missing_errors_doc,
    clippy::missing_panics_doc
)]

/*
 *  Copyright (C) 2024 Cisco Systems, Inc. and/or its affiliates. All rights reserved.
 *
 *  This program is free software; you can redistribute it and/or modify
 *  it under the terms of the GNU General Public License version 2 as
 *  published by the Free Software Foundation.
 *
 *  This program is distributed in the hope that it will be useful,
 *  but WITHOUT ANY WARRANTY; without even the implied warranty of
 *  MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 *  GNU General Public License for more details.
 *
 *  You should have received a copy of the GNU General Public License
 *  along with this program; if not, write to the Free Software
 *  Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston,
 *  MA 02110-1301, USA.
 */

use anyhow::{anyhow, Result};
use clam_sigutil::SigType;
use clap::Parser;
use std::{
    fs::File,
    io::{BufRead, BufReader, Read},
    path::{Path, PathBuf},
    str,
    time::{Duration, Instant},
};

#[derive(Parser, Debug)]
#[command(version, about, long_about = None)]
#[allow(clippy::struct_excessive_bools)]
struct Opt {
    /// Files or directory containing files to process
    #[clap(name = "FILE_OR_DIR")]
    paths: Vec<PathBuf>,

    /// Report on each file read
    #[arg(long, short)]
    verbose: bool,

    /// Perform additional validation on signatures
    #[arg(long)]
    validate: bool,

    /// Print original signatures as they're read
    #[arg(long)]
    print_orig: bool,

    /// Dump signatures in debug format
    #[arg(long)]
    dump_debug: bool,

    /// Dump signatures in long debug format
    #[arg(long)]
    dump_debug_long: bool,

    /// Report required features
    #[arg(long)]
    print_features: bool,

    /// Signature type for stdin, specified as file extension
    #[arg(alias = "sigtype", long, value_parser = clap::value_parser!(SigType))]
    sig_type: Option<SigType>,

    /// Re-export signatures after parsing and verify
    #[arg(long)]
    check_export: bool,
}

pub fn main() -> Result<()> {
    let opt = Opt::parse();

    let err_count = if opt.paths.is_empty() {
        match opt.sig_type {
            None => {
                eprintln!("Must specify --sigtype when taking input from stdin");
                std::process::exit(1);
            }
            Some(sig_type) => {
                if opt.verbose {
                    eprint!("<stdin>:");
                }
                match process_sigs(&opt, sig_type, &mut std::io::stdin()) {
                    Ok(()) => 0,
                    Err(_) => 1,
                }
            }
        }
    } else {
        let mut err_count = 0;
        for path in opt.paths.iter().map(PathBuf::as_path) {
            if let Err(e) = process_path(path, &opt) {
                eprintln!("processing {path}: {e}", path = path.display());
                err_count += 1;
            }
        }
        err_count
    };

    if err_count > 0 {
        Err(anyhow!("{} errors encountered", err_count))
    } else {
        Ok(())
    }
}

fn process_path(path: &Path, opt: &Opt) -> Result<()> {
    if std::fs::metadata(path)?.is_dir() {
        process_dir(path, opt)
    } else {
        process_file(path, opt)
    }
}

fn process_dir(path: &Path, opt: &Opt) -> Result<()> {
    let dh = std::fs::read_dir(path)
        .map_err(|e| anyhow!("Unable to open directory {:?}: {}", path, e))?;

    let mut err_count = 0;
    for rd_result in dh {
        match rd_result {
            Ok(dirent) => {
                if dirent
                    .path()
                    .file_name()
                    .unwrap()
                    .to_str()
                    .unwrap()
                    .starts_with('.')
                {
                    continue;
                }
                if let Err(e) = process_path(&dirent.path(), opt) {
                    eprintln!("Error processing path {}: {e}", dirent.path().display());
                    err_count += 1;
                }
            }
            Err(e) => {
                eprintln!("Error reading directory {path}: {e}", path = path.display());
                err_count += 1;
            }
        }
    }

    if err_count > 0 {
        Err(anyhow!("{} errors encountered", err_count))
    } else {
        Ok(())
    }
}

fn process_file(path: &Path, opt: &Opt) -> Result<()> {
    if opt.verbose {
        eprint!("{path}:", path = path.display());
    }

    let extension = path
        .extension()
        .ok_or_else(|| anyhow!("missing file extension"))?
        .to_str()
        .unwrap();
    if let Some(sig_type) = SigType::from_file_extension(extension) {
        let mut fh = File::open(path)?;
        process_sigs(opt, sig_type, &mut fh)?;
    } else if let Some(message) = unsupported_signature_type_message(extension) {
        eprintln!("{prefix}{message}", prefix = diagnostic_prefix(opt));
    } else {
        eprintln!(
            "{prefix}file extension {extension} doesn't map to known signature type",
            prefix = diagnostic_prefix(opt)
        );
    }
    Ok(())
}

fn diagnostic_prefix(opt: &Opt) -> &'static str {
    if opt.verbose {
        " "
    } else {
        ""
    }
}

fn unsupported_signature_type_message(extension: &str) -> Option<&'static str> {
    Some(match extension {
        "crb" => "Support for .crb is not yet implemented.",
        "info" => "Support for .info is not yet implemented.",
        "idb" => "Support for .idb is not yet implemented.",
        "zmd" | "rmd" | "db" => {
            "Support for deprecated types .zmd, .rmd, and .db are not yet implemented."
        }
        "cfg" => "Support for .cfg is not yet implemented.",
        #[cfg(not(feature = "codesign"))]
        "sign" => "Support for .sign requires the codesign feature.",
        _ => return None,
    })
}

fn process_sigs<F: Read>(opt: &Opt, sig_type: SigType, fh: &mut F) -> Result<()> {
    let start = Instant::now();
    let mut n_records = 0;
    let mut line_no = 0;
    let mut sigbuf = vec![];
    let mut err_count = 0;

    let mut fh = BufReader::new(fh);

    if opt.verbose {
        println!();
    }
    loop {
        sigbuf.clear();
        if fh.read_until(b'\n', &mut sigbuf)? == 0 {
            break;
        }
        line_no += 1;
        if sigbuf.starts_with(b"#") {
            // comment
            continue;
        }
        let sigbuf = if let Some(sigbuf) = sigbuf.strip_suffix(b"\r\n") {
            sigbuf
        } else if let Some(sigbuf) = sigbuf.strip_suffix(b"\n") {
            sigbuf
        } else {
            return Err(anyhow!("missing final newline or CRLF"));
        };
        n_records += 1;

        if opt.print_orig {
            println!(
                " < {}",
                str::from_utf8(sigbuf).unwrap_or("!!! Not Unicode !!!")
            );
        }
        let sigbuf = sigbuf.into();
        match clam_sigutil::signature::parse_from_cvd_with_meta(sig_type, &sigbuf) {
            Ok((sig, sigmeta)) => {
                if opt.dump_debug_long {
                    println!(" * {:#?} f_level{:?}", sig, sig.computed_feature_level());
                } else if opt.dump_debug {
                    println!(" * {:?} f_level{:?}", sig, sig.computed_feature_level());
                }
                if opt.print_features {
                    println!(" > {:?}", sig.features());
                }

                if opt.validate {
                    if let Err(e) = sig.validate(&sigmeta) {
                        eprintln!(
                            "Signature on line {line_no} failed validation:\n  {sigbuf}\n  Error: {e}\n"
                        );
                        err_count += 1;
                    }
                }

                if opt.check_export {
                    match sig.to_sigbytes_with_meta(&sigmeta) {
                        Ok(exported)
                            if !exported.as_bytes().eq_ignore_ascii_case(sigbuf.as_bytes()) =>
                        {
                            eprintln!("Export mismatch:");
                            eprintln!(" < {sigbuf}");
                            eprintln!(" > {exported}");
                        }
                        Ok(_) => {}
                        Err(error) => {
                            eprintln!("Unable to export signature on line {line_no}: {error}");
                            err_count += 1;
                        }
                    }
                }
            }
            Err(e) => {
                if !matches!(
                    e,
                    clam_sigutil::signature::FromSigBytesParseError::UnsupportedSigType
                ) {
                    eprintln!("Unable to process line {line_no}:\n  {sigbuf}\n  Error: {e}\n");
                    err_count += 1;
                }
            }
        }
    }

    let elapsed = start.elapsed();
    if n_records > 0 {
        if opt.verbose {
            println!(
                " - {} records in {:?} ({:?}/record)",
                n_records,
                elapsed,
                Duration::from_nanos((elapsed.as_nanos() / n_records).try_into()?)
            );
        }
    } else {
        eprintln!(" - no records");
    }
    if err_count > 0 {
        return Err(anyhow!("{} errors encountered", err_count));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::unsupported_signature_type_message;

    #[test]
    fn unsupported_signature_type_messages_are_cli_owned() {
        assert_eq!(
            unsupported_signature_type_message("crb"),
            Some("Support for .crb is not yet implemented.")
        );
        assert_eq!(
            unsupported_signature_type_message("info"),
            Some("Support for .info is not yet implemented.")
        );
        assert_eq!(
            unsupported_signature_type_message("idb"),
            Some("Support for .idb is not yet implemented.")
        );
        assert_eq!(
            unsupported_signature_type_message("db"),
            Some("Support for deprecated types .zmd, .rmd, and .db are not yet implemented.")
        );
        assert_eq!(
            unsupported_signature_type_message("cfg"),
            Some("Support for .cfg is not yet implemented.")
        );
        #[cfg(not(feature = "codesign"))]
        assert_eq!(
            unsupported_signature_type_message("sign"),
            Some("Support for .sign requires the codesign feature.")
        );
        #[cfg(feature = "codesign")]
        assert_eq!(unsupported_signature_type_message("sign"), None);
        assert_eq!(unsupported_signature_type_message("ndb"), None);
    }
}
