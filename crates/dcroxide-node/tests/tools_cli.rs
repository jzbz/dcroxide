// SPDX-License-Identifier: ISC
//! Command line integration checks for the tool binaries: addblock's
//! configuration exits with dcrd's codes and error texts (including
//! the help-exits-nonzero quirk) plus an end-to-end empty import over
//! a fresh mainnet database, and promptsecret's Go-flag exits with
//! the non-terminal read failure.

use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

/// A unique scratch directory under the system temp directory so
/// concurrent tests never share a datadir.
fn scratch(tag: &str) -> PathBuf {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir =
        std::env::temp_dir().join(format!("dcroxide-tools-{tag}-{}-{seq}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("create scratch dir");
    dir
}

fn run_addblock(args: &[&str]) -> (String, String, i32) {
    let out = Command::new(env!("CARGO_BIN_EXE_addblock"))
        .args(args)
        .stdin(Stdio::null())
        .output()
        .expect("run addblock binary");
    (
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
        out.status.code().unwrap_or(-1),
    )
}

fn run_promptsecret(args: &[&str]) -> (String, String, i32) {
    let out = Command::new(env!("CARGO_BIN_EXE_promptsecret"))
        .args(args)
        .stdin(Stdio::null())
        .output()
        .expect("run promptsecret binary");
    (
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
        out.status.code().unwrap_or(-1),
    )
}

/// addblock --help prints the usage and exits 1 (dcrd's realMain
/// returns the go-flags help error to an os.Exit(1)).
#[test]
fn addblock_help_exits_one() {
    let (stdout, _, code) = run_addblock(&["--help"]);
    assert_eq!(code, 1);
    assert!(stdout.contains("Usage:"), "stdout: {stdout}");
    assert!(stdout.contains("--noexistsaddrindex"), "stdout: {stdout}");
}

/// Conflicting networks exit with dcrd's exact error text.
#[test]
fn addblock_refuses_conflicting_networks() {
    let (_, stderr, code) = run_addblock(&["--testnet", "--simnet"]);
    assert_eq!(code, 1);
    assert!(
        stderr
            .contains("loadConfig: the testnet, regtest, and simnet params can't be used together"),
        "stderr: {stderr}"
    );
}

/// An unknown flag surfaces go-flags' text and the help on stderr.
#[test]
fn addblock_refuses_unknown_flags() {
    let (_, stderr, code) = run_addblock(&["--bogus"]);
    assert_eq!(code, 1);
    assert!(stderr.contains("unknown flag `bogus'"), "stderr: {stderr}");
    assert!(stderr.contains("Usage:"), "stderr: {stderr}");
}

/// A bad database type and a missing input file exit with dcrd's
/// texts.
#[test]
fn addblock_validates_dbtype_and_infile() {
    let (_, stderr, code) = run_addblock(&["--dbtype", "leveldb"]);
    assert_eq!(code, 1);
    assert!(
        stderr.contains("the specified database type [leveldb] is invalid"),
        "stderr: {stderr}"
    );

    let (_, stderr, code) = run_addblock(&["-i", "/nonexistent/bootstrap.dat"]);
    assert_eq!(code, 1);
    assert!(
        stderr.contains("the specified block file [/nonexistent/bootstrap.dat] does not exist"),
        "stderr: {stderr}"
    );
}

/// An empty bootstrap file imports zero blocks end to end: the block
/// database is created, the genesis chain state loads, and the final
/// tally reports nothing processed.
#[test]
fn addblock_imports_an_empty_file() {
    let dir = scratch("empty-import");
    let infile = dir.join("bootstrap.dat");
    std::fs::write(&infile, b"").expect("write empty bootstrap");

    let (stdout, stderr, code) = run_addblock(&[
        "--datadir",
        dir.to_str().expect("utf8 path"),
        "-i",
        infile.to_str().expect("utf8 path"),
    ]);
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(code, 0, "stdout: {stdout}\nstderr: {stderr}");
    assert!(stdout.contains("Block database loaded"), "stdout: {stdout}");
    assert!(
        stdout.contains("Processed a total of 0 blocks (0 imported, 0 already known) in "),
        "stdout: {stdout}"
    );
}

/// promptsecret without a terminal fails the read with Go's error
/// shape and exit code (on unix stty refuses the null stdin exactly
/// like Go's ReadPassword refuses a pipe).
#[test]
fn promptsecret_fails_without_a_terminal() {
    let (stdout, stderr, code) = run_promptsecret(&[]);
    assert_eq!(code, 1);
    assert!(stdout.is_empty(), "no secret may reach stdout: {stdout}");
    assert!(
        stderr.contains("unable to read secret: "),
        "stderr: {stderr}"
    );
}

/// The Go flag package exits: -h prints the usage and exits 0, a bad
/// value and an unknown flag print the message plus the usage and
/// exit 2.
#[test]
fn promptsecret_flag_exits() {
    let (_, stderr, code) = run_promptsecret(&["-h"]);
    assert_eq!(code, 0);
    assert!(
        stderr.contains("Usage of promptsecret:"),
        "stderr: {stderr}"
    );

    let (_, stderr, code) = run_promptsecret(&["-n", "abc"]);
    assert_eq!(code, 2);
    assert!(
        stderr.contains("invalid value \"abc\" for flag -n: parse error"),
        "stderr: {stderr}"
    );
    assert!(
        stderr.contains("Usage of promptsecret:"),
        "stderr: {stderr}"
    );

    let (_, stderr, code) = run_promptsecret(&["-x"]);
    assert_eq!(code, 2);
    assert!(
        stderr.contains("flag provided but not defined: -x"),
        "stderr: {stderr}"
    );

    let (_, stderr, code) = run_promptsecret(&["-n"]);
    assert_eq!(code, 2);
    assert!(
        stderr.contains("flag needs an argument: -n"),
        "stderr: {stderr}"
    );
}

fn run_gencerts(args: &[&str]) -> (String, String, i32) {
    let out = Command::new(env!("CARGO_BIN_EXE_gencerts"))
        .args(args)
        .stdin(Stdio::null())
        .output()
        .expect("run gencerts binary");
    (
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
        out.status.code().unwrap_or(-1),
    )
}

/// gencerts' exits: help exits 0, a wrong argument count prints the
/// help to stderr and exits 2, an unknown algorithm exits 2 with its
/// quoted name, and pairing -C without -K is a fatal exit 1.
#[test]
fn gencerts_cli_exits() {
    let (stdout, _, code) = run_gencerts(&["--help"]);
    assert_eq!(code, 0);
    assert!(stdout.contains("Usage:"), "stdout: {stdout}");

    let (_, stderr, code) = run_gencerts(&["only-one-arg"]);
    assert_eq!(code, 2);
    assert!(stderr.contains("Usage:"), "stderr: {stderr}");

    let (_, stderr, code) = run_gencerts(&["-a", "DSA", "cert.pem", "key.pem"]);
    assert_eq!(code, 2);
    assert!(
        stderr.contains("unknown algorithm \"DSA\""),
        "stderr: {stderr}"
    );

    let (_, stderr, code) = run_gencerts(&["-C", "ca.pem", "cert.pem", "key.pem"]);
    assert_eq!(code, 1);
    assert!(
        stderr.contains("-C and -K must be used together"),
        "stderr: {stderr}"
    );
}

/// The full flow over the built binary: generate a signing authority
/// with -L, issue a localhost leaf from it, refuse to overwrite
/// without -f, and prove the chain works by completing a rustls
/// handshake with the CA as the trust root.
#[test]
fn gencerts_authority_issues_a_working_tls_chain() {
    use std::io::{Read as _, Write as _};
    use std::sync::Arc;

    // Both ends on the provider the daemon serves and dials with, named
    // explicitly, as every configuration the daemon builds names it: there
    // is no process default (ADR-0015).  With dcrd 1468d0bc, gencerts
    // defaults to P-521, which lives in `RPC_SIG_ALGS` / `ALL_KX_GROUPS`.
    let mut provider = dcroxide_tlscrypto::default_provider();
    provider.kx_groups = dcroxide_tlscrypto::ALL_KX_GROUPS.to_vec();
    provider.signature_verification_algorithms = dcroxide_tlscrypto::RPC_SIG_ALGS;
    let provider = Arc::new(provider);

    let dir = scratch("gencerts");
    let ca_cert = dir.join("ca.pem").to_string_lossy().into_owned();
    let ca_key = dir.join("ca.key").to_string_lossy().into_owned();
    let leaf_cert = dir.join("leaf.pem").to_string_lossy().into_owned();
    let leaf_key = dir.join("leaf.key").to_string_lossy().into_owned();

    // The authority (with -S so it can issue).
    let (_, stderr, code) = run_gencerts(&["-S", "-L", "-o", "test-ca", &ca_cert, &ca_key]);
    assert_eq!(code, 0, "stderr: {stderr}");

    // Overwrite refusal without -f, with dcrd's quoted text.
    let (_, stderr, code) = run_gencerts(&["-S", "-L", &ca_cert, &ca_key]);
    assert_eq!(code, 1);
    assert!(
        stderr.contains(&format!("certificate file \"{ca_cert}\" already exists")),
        "stderr: {stderr}"
    );

    // The issued localhost leaf.
    let (_, stderr, code) = run_gencerts(&[
        "-C",
        &ca_cert,
        "-K",
        &ca_key,
        "-L",
        "-o",
        "test-leaf",
        &leaf_cert,
        &leaf_key,
    ]);
    assert_eq!(code, 0, "stderr: {stderr}");

    // A rustls handshake: server presents the leaf, the client trusts
    // only the CA and requires the localhost name.
    use rustls::pki_types::pem::PemObject;
    let load_certs = |path: &str| -> Vec<rustls::pki_types::CertificateDer<'static>> {
        let pem = std::fs::read(path).expect("read pem");
        rustls::pki_types::CertificateDer::pem_slice_iter(&pem)
            .collect::<Result<Vec<_>, _>>()
            .expect("parse certs")
    };
    let leaf_chain = load_certs(&leaf_cert);
    let key_pem = std::fs::read(&leaf_key).expect("read key");
    let key = rustls::pki_types::PrivateKeyDer::from_pem_slice(&key_pem).expect("parse key");

    let mut roots = rustls::RootCertStore::empty();
    for cert in load_certs(&ca_cert) {
        roots.add(cert).expect("trust the generated CA");
    }

    let server_config = rustls::ServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_safe_default_protocol_versions()
        .expect("the provider's versions")
        .with_no_client_auth()
        .with_single_cert(leaf_chain, key)
        .expect("server config over the issued pair");
    let client_config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("the provider's versions")
        .with_root_certificates(roots)
        .with_no_client_auth();

    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let server = std::thread::spawn(move || {
        let (stream, _) = listener.accept().expect("accept");
        let conn = rustls::ServerConnection::new(Arc::new(server_config)).expect("server conn");
        let mut tls = rustls::StreamOwned::new(conn, stream);
        let mut buf = [0u8; 4];
        tls.read_exact(&mut buf).expect("read over tls");
        tls.write_all(b"pong").expect("write over tls");
        buf
    });

    let stream = std::net::TcpStream::connect(addr).expect("connect");
    let name = rustls::pki_types::ServerName::try_from("localhost").expect("name");
    let conn = rustls::ClientConnection::new(Arc::new(client_config), name).expect("client conn");
    let mut tls = rustls::StreamOwned::new(conn, stream);
    tls.write_all(b"ping").expect("write over tls");
    let mut reply = [0u8; 4];
    tls.read_exact(&mut reply).expect("read over tls");
    assert_eq!(&reply, b"pong", "the chain must satisfy the handshake");
    assert_eq!(&server.join().expect("server thread"), b"ping");

    let _ = std::fs::remove_dir_all(&dir);
}

/// A CA key none of Go's parsers reads is refused as dcrd's gencerts
/// refuses it (`cmd/gencerts/gencerts.go:140-143`): "open CA keypair: ",
/// then `tls.X509KeyPair`'s "tls: failed to parse private key: " and the
/// PKCS#8 parser's error, and exit 1.
#[test]
fn gencerts_refuses_an_unreadable_ca_key_with_gos_cause() {
    let dir = scratch("gencerts-ca-key");
    let path = |name: &str| dir.join(name).to_string_lossy().into_owned();
    let (ca_cert, ca_key) = (path("ca.pem"), path("ca.key"));
    let (_, stderr, code) = run_gencerts(&["-S", "-o", "test-ca", &ca_cert, &ca_key]);
    assert_eq!(code, 0, "stderr: {stderr}");

    // "not a key", in base64.
    std::fs::write(
        &ca_key,
        "-----BEGIN PRIVATE KEY-----\nbm90IGEga2V5\n-----END PRIVATE KEY-----\n",
    )
    .expect("write the key");
    let (leaf_cert, leaf_key) = (path("leaf.pem"), path("leaf.key"));
    let (_, stderr, code) = run_gencerts(&["-C", &ca_cert, "-K", &ca_key, &leaf_cert, &leaf_key]);
    assert_eq!(code, 1);
    assert_eq!(
        stderr,
        "open CA keypair: tls: failed to parse private key: asn1: structure error: tags don't \
         match (16 vs {class:1 tag:14 length:111 isCompound:true}) {optional:false \
         explicit:false application:false private:false defaultValue:<nil> tag:<nil> \
         stringType:0 timeType:0 set:false omitEmpty:false} pkcs8 @2\n"
    );
    assert!(!std::path::Path::new(&leaf_cert).exists());

    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn gencerts_force_tightens_existing_permissive_key_file() {
    use std::os::unix::fs::PermissionsExt;

    let dir = scratch("gencerts-perm");
    let path = |name: &str| dir.join(name).to_string_lossy().into_owned();
    let (cert, key) = (path("cert.pem"), path("key.pem"));

    std::fs::write(&key, "old").expect("seed key");
    std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o644)).expect("chmod 0644");

    let (_, stderr, code) = run_gencerts(&["-f", "-o", "test-ca", &cert, &key]);
    assert_eq!(code, 0, "stderr: {stderr}");

    let mode = std::fs::metadata(&key)
        .expect("stat key")
        .permissions()
        .mode()
        & 0o777;
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(
        mode, 0o600,
        "gencerts -f must tighten pre-existing permissive key file to 0600, got {mode:#o}"
    );
}
