// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! A small command line client for the federation smoke test (`make fed-smoke`):
//! it holds the identity key of one session in a directory and does what a
//! script cannot, the signing.
//!
//! ```text
//! fed_probe [--ca ca.pem] [--resolve host=ip]... <command> [options]
//!   enroll     --server URL --fid FID --hsat TOKEN --dir DIR   new key, ID-Cert from the home server
//!   fsat       --server URL --domain DOMAIN --dir DIR          key trial against a host; prints the FSAT
//!   invalidate --server URL --dir DIR                          signed notice that the ID-Cert is invalid
//! ```
//!
//! Results are printed as one line of JSON. `--resolve` points a host name at an
//! IP address (`*.localhost` does not resolve in every container).

use std::{
    collections::HashMap,
    net::SocketAddr,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

use harmony_client::federation::FederationClient;
use harmony_core::{
    certs::{IdCert, IdCsr},
    fid::Fid,
    keys::SigningKey,
    session_id::SessionId,
};
use serde_json::{Value, json};

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

struct Args {
    ca: Option<PathBuf>,
    resolve: Vec<(String, SocketAddr)>,
    command: String,
    options: HashMap<String, String>,
}

fn parse() -> Result<Args, String> {
    let mut args = std::env::args().skip(1);
    let (mut ca, mut resolve, mut command) = (None, Vec::new(), None);
    let mut options = HashMap::new();
    while let Some(arg) = args.next() {
        let mut value = |name: &str| args.next().ok_or(format!("{name} needs a value"));
        match arg.as_str() {
            "--ca" => ca = Some(PathBuf::from(value("--ca")?)),
            "--resolve" => {
                let spec = value("--resolve")?;
                let (host, ip) = spec.split_once('=').ok_or("--resolve host=ip")?;
                let ip: std::net::IpAddr = ip.parse().map_err(|e| format!("--resolve: {e}"))?;
                resolve.push((host.to_owned(), SocketAddr::new(ip, 0)));
            }
            flag if flag.starts_with("--") => {
                options.insert(flag[2..].to_owned(), value(flag)?);
            }
            other if command.is_none() => command = Some(other.to_owned()),
            other => return Err(format!("unexpected argument {other}")),
        }
    }
    Ok(Args {
        ca,
        resolve,
        command: command.ok_or("no command (enroll, fsat or invalidate)")?,
        options,
    })
}

fn option<'a>(args: &'a Args, name: &str) -> Result<&'a str, String> {
    args.options
        .get(name)
        .map(String::as_str)
        .ok_or_else(|| format!("--{name} is required"))
}

fn http(args: &Args) -> Result<reqwest::Client, String> {
    harmony_client::tls::install_crypto_provider();
    let mut builder = reqwest::Client::builder().timeout(std::time::Duration::from_secs(20));
    if let Some(ca) = &args.ca {
        let pem = std::fs::read(ca).map_err(|e| format!("{}: {e}", ca.display()))?;
        for cert in reqwest::Certificate::from_pem_bundle(&pem).map_err(|e| e.to_string())? {
            builder = builder.add_root_certificate(cert);
        }
    }
    for (host, addr) in &args.resolve {
        builder = builder.resolve(host, *addr);
    }
    builder.build().map_err(|e| e.to_string())
}

fn load(dir: &Path) -> Result<(SigningKey, Value), String> {
    let pem = std::fs::read_to_string(dir.join("key.pem")).map_err(|e| e.to_string())?;
    let key = SigningKey::from_pkcs8_pem(&pem).map_err(|e| e.to_string())?;
    let meta = std::fs::read_to_string(dir.join("meta.json")).map_err(|e| e.to_string())?;
    Ok((key, serde_json::from_str(&meta).map_err(|e| e.to_string())?))
}

async fn enroll(args: &Args) -> Result<Value, String> {
    let fid: Fid = option(args, "fid")?
        .parse()
        .map_err(|e| format!("--fid: {e}"))?;
    let dir = PathBuf::from(option(args, "dir")?);
    let server = option(args, "server")?.trim_end_matches('/');
    let key = SigningKey::generate_ed25519(&mut rand::rngs::OsRng);
    let session_id: SessionId = format!("p{:08x}", rand::random::<u32>())
        .parse()
        .map_err(|e| format!("{e:?}"))?;
    let csr = IdCsr::actor(&fid, session_id.clone(), &key).map_err(|e| e.to_string())?;
    let response = http(args)?
        .post(format!("{server}/.p2/core/v1/idcert/generate"))
        .bearer_auth(option(args, "hsat")?)
        .json(&json!({ "idCsr": csr.to_pem() }))
        .send()
        .await
        .map_err(|e| e.to_string())?;
    let status = response.status();
    let body: Value = response.json().await.map_err(|e| e.to_string())?;
    if !status.is_success() {
        return Err(format!("generate answered {status}: {body}"));
    }
    let cert =
        IdCert::from_pem(body["idCert"].as_str().ok_or("no idCert")?).map_err(|e| e.to_string())?;
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let pem = key.to_pkcs8_pem().map_err(|e| e.to_string())?;
    std::fs::write(dir.join("key.pem"), pem.as_bytes()).map_err(|e| e.to_string())?;
    let meta = json!({
        "fid": fid.to_string(),
        "session_id": session_id.to_string(),
        "serial": cert.serial().to_decimal(),
    });
    std::fs::write(dir.join("meta.json"), meta.to_string()).map_err(|e| e.to_string())?;
    Ok(meta)
}

async fn fsat(args: &Args) -> Result<Value, String> {
    let (key, meta) = load(Path::new(option(args, "dir")?))?;
    let fid: Fid = meta["fid"]
        .as_str()
        .ok_or("meta")?
        .parse()
        .map_err(|e| format!("{e}"))?;
    let serial = harmony_core::certs::Serial::from_decimal(meta["serial"].as_str().ok_or("meta")?)
        .ok_or("bad serial")?;
    let session = FederationClient::new(http(args)?)
        .acquire_fsat(
            option(args, "server")?,
            option(args, "domain")?,
            &fid,
            &serial,
            &key,
            now(),
        )
        .await
        .map_err(|e| e.to_string())?;
    Ok(json!({
        "access_token": session.token.expose(),
        "session_id": session.session_id.to_string(),
        "expires_at": session.expires_at,
    }))
}

async fn invalidate(args: &Args) -> Result<Value, String> {
    let (key, meta) = load(Path::new(option(args, "dir")?))?;
    let fid: Fid = meta["fid"]
        .as_str()
        .ok_or("meta")?
        .parse()
        .map_err(|e| format!("{e}"))?;
    let serial: u64 = meta["serial"]
        .as_str()
        .ok_or("meta")?
        .parse()
        .map_err(|_| "bad serial")?;
    FederationClient::new(http(args)?)
        .notify_invalidation(option(args, "server")?, &fid, serial, now(), &key)
        .await
        .map_err(|e| e.to_string())?;
    Ok(json!({ "invalidated": serial.to_string() }))
}

#[tokio::main(flavor = "current_thread")]
async fn main() {
    let result = match parse() {
        Ok(args) => match args.command.as_str() {
            "enroll" => enroll(&args).await,
            "fsat" => fsat(&args).await,
            "invalidate" => invalidate(&args).await,
            other => Err(format!("unknown command {other}")),
        },
        Err(err) => Err(err),
    };
    match result {
        Ok(value) => println!("{value}"),
        Err(err) => {
            eprintln!("fed_probe: {err}");
            std::process::exit(1);
        }
    }
}
