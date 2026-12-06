/*
   Copyright 2021 Rustam Kulenov

   Licensed under the Apache License, Version 2.0 (the "License");
   you may not use this file except in compliance with the License.
   You may obtain a copy of the License at

       http://www.apache.org/licenses/LICENSE-2.0

   Unless required by applicable law or agreed to in writing, software
   distributed under the License is distributed on an "AS IS" BASIS,
   WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
   See the License for the specific language governing permissions and
   limitations under the License.
*/

mod kdbx;

use kdbx::content::Content;
use std::ffi::OsString;
use std::fs::OpenOptions;
use std::io::{self, BufRead};
use structopt::StructOpt;

use kdbx::kdbx_reader::*;

const PASSWORD_ENV_VAR: &str = "KEEPASS_CLI_PASSWORD";

#[derive(StructOpt)]
struct Cli {
    #[structopt(short = "f", long = "file", parse(from_os_str))]
    file: std::path::PathBuf,

    #[structopt(
        short = "p",
        long = "password",
        help = "Password, -- for stdin, or KEEPASS_CLI_PASSWORD when omitted"
    )]
    password: Option<String>,
}

fn parse_args(args: impl IntoIterator<Item = OsString>) -> Cli {
    let mut args: Vec<_> = args.into_iter().collect();
    let mut index = 1;

    while index + 1 < args.len() {
        if (args[index] == "--password" || args[index] == "-p") && args[index + 1] == "--" {
            args[index] = if args[index] == "--password" {
                OsString::from("--password=--")
            } else {
                OsString::from("-p=--")
            };
            args.remove(index + 1);
            break;
        }
        index += 1;
    }

    Cli::from_iter(args)
}

fn resolve_password(password: Option<String>, env_password: Option<String>) -> io::Result<String> {
    match password {
        Some(password) if password == "--" => {
            let stdin = io::stdin();
            read_password(&mut stdin.lock())
        }
        Some(password) => Ok(password),
        None => env_password.ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("provide --password or set {PASSWORD_ENV_VAR}"),
            )
        }),
    }
}

fn read_password(reader: &mut impl BufRead) -> io::Result<String> {
    let mut password = String::new();
    if reader.read_line(&mut password)? == 0 {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "no password received on stdin",
        ));
    }

    if password.ends_with('\n') {
        password.pop();
        if password.ends_with('\r') {
            password.pop();
        }
    }

    Ok(password)
}

fn main() -> io::Result<()> {
    let args = parse_args(std::env::args_os());
    let env_password = if args.password.is_none() {
        match std::env::var(PASSWORD_ENV_VAR) {
            Ok(password) => Some(password),
            Err(std::env::VarError::NotPresent) => None,
            Err(std::env::VarError::NotUnicode(_)) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("{PASSWORD_ENV_VAR} must contain valid UTF-8"),
                ));
            }
        }
    } else {
        None
    };
    let password = resolve_password(args.password, env_password)?;

    let f = OpenOptions::new().read(true).open(args.file);

    let mut file = match f {
        Ok(f) => f,
        Err(e) => {
            println!("Failed to open file: {}", e);
            panic!();
        }
    };

    match KdbxReader::read_from(&mut file, &password) {
        Ok(doc) => {
            let content = Content::new(doc);
            println!("\r\n--------------------------\r\nRoot entries:");
            println!("{:?}", content);
        }
        Err(e) => println!("{:?}", e),
    };

    Ok(())
}

#[cfg(test)]
mod tests {

    use super::{parse_args, read_password, resolve_password};
    use minidom::ElementBuilder;

    use crate::kdbx::crypt::ciphers::AES256Cipher;
    use crate::kdbx::decompress::NoCompression;
    use crate::kdbx::kdbx_writer::KdbxWriter;

    use super::kdbx::kdbx_reader::*;
    use std::ffi::OsString;
    use std::fs::OpenOptions;
    use std::io::{Cursor, ErrorKind};

    const ZIPPED_FILE: &str = "testfiles/AES-256-KDF-zip-Q12345.kdbx";
    const NONZIPPED_FILE: &str = "testfiles/AES-256-KDF-nonzip-Q12345.kdbx";
    const PASSWORD: &str = "Q12345";

    #[test]
    fn password_sentinel_is_parsed_for_long_and_short_options() {
        for option in ["--password", "-p"] {
            let args = vec![
                OsString::from("keepass-cli"),
                OsString::from("--file"),
                OsString::from("database.kdbx"),
                OsString::from(option),
                OsString::from("--"),
            ];
            let parsed = parse_args(args);

            assert_eq!(parsed.password.as_deref(), Some("--"));
        }
    }

    #[test]
    fn explicit_password_takes_precedence_over_environment() {
        let password =
            resolve_password(Some("cli-password".into()), Some("env-password".into())).unwrap();

        assert_eq!(password, "cli-password");
    }

    #[test]
    fn environment_password_is_used_when_option_is_omitted() {
        let password = resolve_password(None, Some("env-password".into())).unwrap();

        assert_eq!(password, "env-password");
    }

    #[test]
    fn missing_password_returns_actionable_error() {
        let error = resolve_password(None, None).unwrap_err();

        assert_eq!(error.kind(), ErrorKind::InvalidInput);
        assert!(error.to_string().contains("KEEPASS_CLI_PASSWORD"));
    }

    #[test]
    fn stdin_password_strips_one_line_ending_and_preserves_spaces() {
        let mut input = Cursor::new(b"  stdin password  \r\nnext line");

        assert_eq!(read_password(&mut input).unwrap(), "  stdin password  ");
    }

    /// Tests KDBX4 reader with AES256 encrypted, zipped payload.
    #[test]
    fn reader_aes256_zipped() {
        let f = OpenOptions::new().read(true).open(ZIPPED_FILE);

        let mut file = match f {
            Ok(f) => f,
            Err(e) => {
                println!("Failed to open file: {}", e);
                panic!();
            }
        };

        let _ = KdbxReader::read_from(&mut file, PASSWORD).unwrap();
    }

    /// Tests KDBX4 reader with AES256 encrypted, nonzipped payload.
    #[test]
    fn reader_aes256_unzipped() {
        let f = OpenOptions::new().read(true).open(NONZIPPED_FILE);

        let mut file = match f {
            Ok(f) => f,
            Err(e) => {
                println!("Failed to open file: {}", e);
                panic!();
            }
        };

        let _ = KdbxReader::read_from(&mut file, PASSWORD).unwrap();
    }

    #[ignore = "Writer is not iplemented yet"]
    #[test]
    fn writer_and_reader_test() {
        let mut stream = <Vec<u8>>::with_capacity(1024 * 1024 * 10);
        let payload = minidom::Element::builder("name", "namespace")
            .attr("name", "value")
            .append("inner")
            .build();
        let cipher = AES256Cipher::new(&[0u8; 32], &[0u8; 32]).unwrap();
        let compression = NoCompression {};
        KdbxWriter::write(&mut stream, PASSWORD, payload, &cipher, &compression).unwrap();

        KdbxReader::read_from(&mut stream.as_slice(), PASSWORD).unwrap();
    }
}
