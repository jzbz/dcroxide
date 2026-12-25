// SPDX-License-Identifier: ISC
//! Seeder bootstrap — the daemon driver for the ported HTTPS seeder
//! (dcrd `server.querySeeders` over `connmgr.SeedAddrs`).
//!
//! Each configured seeder is queried on its own thread through a
//! TLS-capable HTTP transport, and the discovered addresses land in the
//! shared address manager with the seeder's resolved IP as their
//! source, giving the automatic dialer its bootstrap candidates.  When
//! every seeder fails and the manager still needs addresses, the round
//! is retried with dcrd's one-to-ten-second backoff until shutdown.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use dcroxide_addrmgr::AddrManager;
use std::io::{Read, Write};

use dcroxide_addrmgr::{HttpsSeederFilters, MAX_RESP_SIZE, SeedEnv, SeederTransport, seed_addrs};
use rustls::pki_types::CertificateDer;

/// The certificates a seeder transport verifies a seeder's chain against.
enum SeederRoots<'a> {
    /// The compiled-in `webpki-roots`, the daemon's (PARITY records how
    /// that differs from dcrd's use of the platform's store).
    WebPki,
    /// These alone, for a seeder whose chain roots nowhere public: the TLS
    /// interop tests' local ones.
    Certs(&'a [CertificateDer<'a>]),
}

impl SeederRoots<'_> {
    /// The roots as ureq's client takes them.
    fn for_ureq(&self) -> ureq::tls::RootCerts {
        match self {
            SeederRoots::WebPki => ureq::tls::RootCerts::WebPki,
            // `to_owned` is how a borrowed certificate becomes `'static`
            // (`ureq-3.5.1/src/tls/cert.rs:76`).
            SeederRoots::Certs(certs) => ureq::tls::RootCerts::new_with_certs(
                &certs
                    .iter()
                    .map(|der| ureq::tls::Certificate::from_der(der).to_owned())
                    .collect::<Vec<_>>(),
            ),
        }
    }

    /// The roots as the proxied client's store, skipping a certificate
    /// that does not parse, as ureq's client does
    /// (`ureq-3.5.1/src/tls/rustls.rs:173-178`).
    fn store(&self) -> rustls::RootCertStore {
        let mut store = rustls::RootCertStore::empty();
        match self {
            SeederRoots::WebPki => store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned()),
            SeederRoots::Certs(certs) => {
                store.add_parsable_certificates(certs.iter().map(|der| der.clone().into_owned()));
            }
        }
        store
    }
}

/// The rustls crypto provider both seeder transports hand their TLS clients:
/// `dcroxide-tlscrypto`'s (ADR-0015), whose default lists are ring's, so a
/// seeder's ClientHello is the one it sent on ring's provider.  Each is
/// handed it explicitly: the node installs no process default, and ureq,
/// without its `rustls` feature's fallback to ring, panics on a connection
/// with neither (`ureq-3.5.1/src/tls/rustls.rs:137-160`).
fn seeder_crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(dcroxide_tlscrypto::default_provider())
}

/// The TLS-capable seeder transport over `ureq` (dcrd's `dcrdDial`
/// behind Go's `http.Client`; the proxy configuration plugs in with the
/// Tor/proxy piece).
pub struct UreqTransport {
    agent: ureq::Agent,
}

impl UreqTransport {
    /// A transport with dcrd's one-minute per-seeder timeout, verifying
    /// seeders against the compiled-in `webpki-roots`: the daemon's.
    pub fn new() -> UreqTransport {
        UreqTransport::with_roots(SeederRoots::WebPki)
    }

    /// [`UreqTransport::new`] trusting `roots` alone, for the TLS interop
    /// tests' local seeders: the same transport and provider hand-off, on
    /// other roots.
    pub fn with_root_certs(roots: &[CertificateDer<'_>]) -> UreqTransport {
        UreqTransport::with_roots(SeederRoots::Certs(roots))
    }

    /// The transport over `roots`, the one place its configuration is made.
    fn with_roots(roots: SeederRoots<'_>) -> UreqTransport {
        let tls = ureq::tls::TlsConfig::builder()
            .provider(ureq::tls::TlsProvider::Rustls)
            .root_certs(roots.for_ureq())
            .unversioned_rustls_crypto_provider(seeder_crypto_provider())
            .build();
        let config = ureq::Agent::config_builder()
            .timeout_global(Some(Duration::from_secs(60)))
            // The seeder logic inspects the status itself.
            .http_status_as_error(false)
            // Seeders are HTTPS-only JSON endpoints and never redirect
            // (matching ProxySeederTransport): disable redirects and
            // require HTTPS so a compromised seeder cannot downgrade to
            // cleartext, redirect into RFC1918/loopback hosts, or drain
            // an uncapped redirect response body.
            .https_only(true)
            .max_redirects(0)
            // dcrd's seeder client is a bare `http.Transport{DialContext:
            // dialFn}` (`addrmgr/seed.go`), whose nil `Proxy` never reads
            // the environment; ureq's default config would route through
            // `ALL_PROXY`/`HTTPS_PROXY`/`HTTP_PROXY` instead.
            .proxy(None)
            .tls_config(tls)
            .build();
        UreqTransport {
            agent: config.new_agent(),
        }
    }
}

impl Default for UreqTransport {
    fn default() -> Self {
        UreqTransport::new()
    }
}

impl SeederTransport for UreqTransport {
    fn get(&mut self, url: &str) -> Result<(u32, Vec<u8>), String> {
        let mut response = self
            .agent
            .get(url)
            .call()
            .map_err(|e| format!("seeder request failed: {e}"))?;
        let status = u32::from(response.status().as_u16());
        // Bound both the raw wire stream (before ureq's gzip decoder,
        // since `Body::as_reader()` defaults to `u64::MAX`) and the
        // decompressed output (dcrd's `io.LimitReader(resp.Body,
        // maxNodes*maxAddrLen)`).  Allow 64 bytes of gzip header/trailer
        // slack on the wire so any valid payload up to `MAX_RESP_SIZE`
        // bytes (compressed or uncompressed) truncates cleanly via
        // `.take(MAX_RESP_SIZE)` without hitting `BodyExceedsLimit`,
        // while a malicious compressed stream cannot spin past the cap.
        // `seed_addrs` truncates to `MAX_RESP_SIZE` again as a safety net.
        let mut body = Vec::new();
        let wire_cap = (MAX_RESP_SIZE as u64).saturating_add(64);
        response
            .body_mut()
            .with_config()
            .limit(wire_cap)
            .reader()
            .take(MAX_RESP_SIZE as u64)
            .read_to_end(&mut body)
            .map_err(|e| format!("seeder response read failed: {e}"))?;
        Ok((status, body))
    }
}

/// A seeder transport that dials through the configured proxy routing
/// (dcrd routes its seeder HTTP transport through `dcrdDial`, so a
/// `--proxy` operator's seeder traffic rides the SOCKS proxy rather
/// than leaking directly).  The connection is established through the
/// [`NodeDialer`](crate::socks::NodeDialer) — SOCKS5 or direct — then
/// wrapped in TLS validated against the public web PKI roots, and a
/// minimal HTTP/1.1 GET reads the seeder's JSON response.
///
/// The client is deliberately small: it sends one `Connection: close`
/// GET and reads the body to end of stream, capped at the connmgr's
/// response limit and bounded by an absolute deadline (dcrd's
/// one-minute request timeout).  It follows no redirects and decodes
/// no chunked transfer encoding — the Decred seeders answer 200 with
/// the JSON body directly — a documented simplification from Go's
/// `http.Client`.
pub struct ProxySeederTransport {
    dialer: crate::socks::NodeDialer,
    timeout: Duration,
    /// The TLS client configuration an `https` seeder is dialed with.
    tls: Arc<rustls::ClientConfig>,
}

impl ProxySeederTransport {
    /// A transport over the given dial routing with dcrd's one-minute
    /// per-seeder request deadline, verifying seeders against the
    /// compiled-in `webpki-roots`: the daemon's.
    pub fn new(dialer: crate::socks::NodeDialer) -> ProxySeederTransport {
        ProxySeederTransport::with_roots(dialer, SeederRoots::WebPki)
    }

    /// [`ProxySeederTransport::new`] trusting `roots` alone, for the TLS
    /// interop tests' local seeders: the same transport and provider
    /// hand-off, on other roots.
    pub fn with_root_certs(
        dialer: crate::socks::NodeDialer,
        roots: &[CertificateDer<'_>],
    ) -> ProxySeederTransport {
        ProxySeederTransport::with_roots(dialer, SeederRoots::Certs(roots))
    }

    /// The transport over `roots`, the one place its configuration is
    /// chosen: the shared one over `webpki-roots`, or one of its own over
    /// other roots.
    fn with_roots(
        dialer: crate::socks::NodeDialer,
        roots: SeederRoots<'_>,
    ) -> ProxySeederTransport {
        let tls = match roots {
            SeederRoots::WebPki => seeder_tls_config(),
            SeederRoots::Certs(_) => seeder_client_config(roots.store()),
        };
        ProxySeederTransport {
            dialer,
            timeout: Duration::from_secs(60),
            tls,
        }
    }
}

/// A URL split into the parts the transport dials and requests.
struct SeederUrl {
    host: String,
    port: u16,
    path_and_query: String,
    tls: bool,
}

fn parse_seeder_url(url: &str) -> Result<SeederUrl, String> {
    let (scheme, rest) = url
        .split_once("://")
        .ok_or_else(|| format!("invalid seeder url: {url}"))?;
    let tls = match scheme {
        "https" => true,
        "http" => false,
        other => return Err(format!("unsupported seeder scheme: {other}")),
    };
    let (authority, path_and_query) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    let (host, port) = match authority.rsplit_once(':') {
        Some((host, port)) => (
            host.to_string(),
            port.parse::<u16>()
                .map_err(|e| format!("invalid seeder port {port}: {e}"))?,
        ),
        None => (authority.to_string(), if tls { 443 } else { 80 }),
    };
    if host.is_empty() {
        return Err(format!("invalid seeder url: {url}"));
    }
    Ok(SeederUrl {
        host,
        port,
        path_and_query: path_and_query.to_string(),
        tls,
    })
}

/// The shared TLS client configuration over the public web PKI roots
/// (built once; rustls' config is meant to be reused).
fn seeder_tls_config() -> Arc<rustls::ClientConfig> {
    static CONFIG: std::sync::OnceLock<Arc<rustls::ClientConfig>> = std::sync::OnceLock::new();
    CONFIG
        .get_or_init(|| seeder_client_config(SeederRoots::WebPki.store()))
        .clone()
}

/// A proxied seeder's TLS client configuration over `roots`, on
/// [`seeder_crypto_provider`].
fn seeder_client_config(roots: rustls::RootCertStore) -> Arc<rustls::ClientConfig> {
    let config = rustls::ClientConfig::builder_with_provider(seeder_crypto_provider())
        .with_safe_default_protocol_versions()
        .expect("rustls default protocol versions")
        .with_root_certificates(roots)
        .with_no_client_auth();
    Arc::new(config)
}

/// A connection whose every read and write is bounded by the time left
/// before one absolute deadline, the way dcrd's per-seeder
/// `context.WithTimeout(ctx, time.Minute)` (`server.go`
/// `querySeeders`) cancels the TLS handshake and the body read together.
/// Each blocking call gets the remaining time as its socket timeout, so
/// a peer trickling one byte at a time cannot stretch the request past
/// the deadline, and once it has passed every call fails at once.
struct DeadlineStream {
    stream: std::net::TcpStream,
    deadline: Instant,
}

impl DeadlineStream {
    /// The time left before the deadline, or a timeout error once it
    /// has passed (a zero socket timeout would mean no timeout at all).
    fn remaining(&self) -> std::io::Result<Duration> {
        let left = self.deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "seeder request deadline exceeded",
            ));
        }
        Ok(left)
    }
}

impl Read for DeadlineStream {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let left = self.remaining()?;
        self.stream.set_read_timeout(Some(left))?;
        self.stream.read(buf)
    }
}

impl Write for DeadlineStream {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let left = self.remaining()?;
        self.stream.set_write_timeout(Some(left))?;
        self.stream.write(buf)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.stream.flush()
    }
}

/// Read the HTTP response off a stream: the status line's code and the
/// body after the header block, capped at the connmgr's limit and
/// bounded by an absolute deadline.
fn read_http_response(mut read: impl Read, deadline: Instant) -> Result<(u32, Vec<u8>), String> {
    // Cap the whole response (header + body) at the connmgr limit plus
    // a small header allowance, so an untrusted seeder cannot force an
    // unbounded read, and stop at the deadline so a slow-trickle seeder
    // cannot pin the seeding round.  The check here runs between reads;
    // the transport's [`DeadlineStream`] bounds each read itself.
    let cap = (MAX_RESP_SIZE as u64).saturating_add(8192) as usize;
    let mut raw = Vec::new();
    let mut chunk = [0u8; 4096];
    while raw.len() < cap {
        if Instant::now() >= deadline {
            return Err("seeder response timed out".to_string());
        }
        match read.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => raw.extend_from_slice(&chunk[..n]),
            // rustls surfaces an unclean TLS close (a peer that shuts
            // the TCP connection without close_notify, common behind
            // CDNs and load balancers) as UnexpectedEof; the
            // Connection: close body framing treats it as end of stream
            // and keeps the bytes already received, as Go's http.Client
            // does.
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => break,
            Err(e) => return Err(format!("seeder response read failed: {e}")),
        }
    }
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| "seeder response missing header terminator".to_string())?;
    let header = &raw[..split];
    let body_start = split.saturating_add(4);
    let status_line = header
        .split(|b| *b == b'\r' || *b == b'\n')
        .next()
        .unwrap_or_default();
    let status = std::str::from_utf8(status_line)
        .ok()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u32>().ok())
        .ok_or_else(|| "seeder response missing status code".to_string())?;
    let mut body = raw[body_start..].to_vec();
    body.truncate(MAX_RESP_SIZE);
    Ok((status, body))
}

impl SeederTransport for ProxySeederTransport {
    fn get(&mut self, url: &str) -> Result<(u32, Vec<u8>), String> {
        let deadline = Instant::now()
            .checked_add(self.timeout)
            .unwrap_or_else(Instant::now);
        let parsed = parse_seeder_url(url)?;
        let stream = self
            .dialer
            .dial(&format!("{}:{}", parsed.host, parsed.port), self.timeout)?;
        // The dial, the TLS handshake, the request and the response
        // share the one deadline, as they share dcrd's request context.
        let stream = DeadlineStream { stream, deadline };

        // The Host header carries the port unless it is the scheme
        // default (Go's http.Client and RFC 7230 both do this).
        let default_port = if parsed.tls { 443 } else { 80 };
        let host_header = if parsed.port == default_port {
            parsed.host.clone()
        } else {
            format!("{}:{}", parsed.host, parsed.port)
        };
        let request = format!(
            "GET {} HTTP/1.1\r\nHost: {host_header}\r\nUser-Agent: dcroxide\r\nAccept: */*\r\nConnection: close\r\n\r\n",
            parsed.path_and_query
        );

        if parsed.tls {
            let server_name = rustls::pki_types::ServerName::try_from(parsed.host.clone())
                .map_err(|e| format!("invalid seeder host {}: {e}", parsed.host))?;
            let conn = rustls::ClientConnection::new(Arc::clone(&self.tls), server_name)
                .map_err(|e| format!("seeder tls setup failed: {e}"))?;
            let mut tls = rustls::StreamOwned::new(conn, stream);
            tls.write_all(request.as_bytes())
                .map_err(|e| format!("seeder request failed: {e}"))?;
            read_http_response(tls, deadline)
        } else {
            let mut stream = stream;
            stream
                .write_all(request.as_bytes())
                .map_err(|e| format!("seeder request failed: {e}"))?;
            read_http_response(stream, deadline)
        }
    }
}
/// The system clock and randomness stamping discovered addresses (the
/// seeder backdates each between three and seven days).
pub struct SystemSeedEnv;

impl SeedEnv for SystemSeedEnv {
    fn now_nanos(&mut self) -> i64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos() as i64)
            .unwrap_or(0)
    }

    /// dcrd's seeder output carries the `AMGR` tag because its addrmgr
    /// logs through the logger the daemon injects there.
    fn log_info(&mut self, msg: &str) {
        crate::logging::info("AMGR", msg);
    }

    fn log_warn(&mut self, msg: &str) {
        crate::logging::warn("AMGR", msg);
    }

    /// dcrd `rand.Duration(duration4Days)` in the seeder's address
    /// conversion (`addrmgr/seed.go:188`).
    ///
    /// From the process-wide generator, and reduced the way dcrd
    /// reduces.  The code this replaced took a full-width kernel draw
    /// and reduced it by modulo over four days in nanoseconds, about
    /// `2^48`, so the bias was near one part in `2^16` where dcrd's
    /// `rand.Duration` goes through the bias-free `Uint64N`.  It also
    /// read the kernel once per address a seeder returns, so the count
    /// per round was set by the reply rather than by this node.
    fn rand_duration(&mut self, max_nanos: i64) -> i64 {
        dcroxide_crypto::rand::duration(max_nanos)
    }
}

/// The running seeder bootstrap; dropping it (or calling
/// [`SeederBoot::shutdown`]) stops the retry loop.
pub struct SeederBoot {
    stop: mpsc::Sender<()>,
    thread: Option<JoinHandle<()>>,
}

impl SeederBoot {
    /// Stop the bootstrap; an in-flight seeder round is abandoned
    /// rather than waited out (its request threads end at the
    /// transport timeout at most, and a seeder host lookup runs on its
    /// seeder's thread, never on the one this joins).
    pub fn shutdown(mut self) {
        self.stop_thread();
    }

    fn stop_thread(&mut self) {
        let (closed, _) = mpsc::channel();
        self.stop = closed;
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

impl Drop for SeederBoot {
    fn drop(&mut self) {
        self.stop_thread();
    }
}

/// Query the network's seeders and feed the discovered addresses into
/// the address manager (dcrd `querySeeders` launched from `Run` when
/// seeding is enabled).  `transport_factory` builds the per-seeder
/// transport, letting tests script the responses.  The seeder hosts
/// resolve through the system resolver, the `dcrdLookup` of a daemon
/// without `--proxy`; see [`start_seeding_with_lookup`].
pub fn start_seeding<T, F>(
    seeders: Vec<String>,
    addr_manager: Arc<Mutex<AddrManager>>,
    required_services: u64,
    transport_factory: F,
) -> SeederBoot
where
    T: SeederTransport,
    F: Fn() -> T + Send + Sync + 'static,
{
    start_seeding_with_lookup(
        seeders,
        addr_manager,
        required_services,
        transport_factory,
        |host: &str| crate::socks::NodeDialer::direct().lookup(host, Duration::ZERO),
    )
}

/// [`start_seeding`] with the seeder host lookup the discovered
/// addresses take their source from: dcrd's `dcrdLookup(seeder)`, so a
/// proxied daemon resolves its seeders through Tor rather than sending
/// their names to the system resolver.
pub fn start_seeding_with_lookup<T, F, L>(
    seeders: Vec<String>,
    addr_manager: Arc<Mutex<AddrManager>>,
    required_services: u64,
    transport_factory: F,
    lookup: L,
) -> SeederBoot
where
    T: SeederTransport,
    F: Fn() -> T + Send + Sync + 'static,
    L: Fn(&str) -> Result<Vec<std::net::IpAddr>, String> + Send + Sync + 'static,
{
    let (stop, stopped) = mpsc::channel::<()>();
    let thread = thread::spawn(move || {
        let filters = HttpsSeederFilters::default().services(required_services);
        let factory = Arc::new(transport_factory);
        let lookup = Arc::new(lookup);
        // Raised as the loop abandons a round on a stop, so a seeder that
        // answers afterwards adds nothing: dcrd's canceled daemon context
        // fails its request instead.
        let abandoned = Arc::new(AtomicBool::new(false));
        // dcrd retries the whole round with a growing backoff while
        // every seeder fails and the manager still needs addresses.
        let mut backoff = Duration::from_secs(1);
        loop {
            // Each seeder runs dcrd's whole `seed` goroutine on its own
            // thread, the source lookup and the addition included, and
            // reports its outcome over a channel rather than being
            // joined, so a shutdown waits out neither an in-flight
            // request nor a lookup (dcrd cancels the requests through
            // the daemon context and never waits for `querySeeders`; the
            // port cannot abort its transports, so the round threads are
            // abandoned instead — their requests run to the transport
            // timeout at most and die with the process).
            let mut err_count = 0usize;
            let (results, resulted) = mpsc::channel::<Result<(), ()>>();
            for seeder in &seeders {
                let seeder = seeder.clone();
                let filters = filters.clone();
                let factory = Arc::clone(&factory);
                let results = results.clone();
                let addr_manager = Arc::clone(&addr_manager);
                let lookup = Arc::clone(&lookup);
                let abandoned = Arc::clone(&abandoned);
                thread::spawn(move || {
                    let mut transport = factory();
                    let outcome = seed(
                        &seeder,
                        &mut transport,
                        &filters,
                        &addr_manager,
                        &*lookup,
                        &abandoned,
                    );
                    let _ = results.send(outcome);
                });
            }
            drop(results);
            let mut outstanding = seeders.len();
            while outstanding > 0 {
                // A stop request or a dropped stop sender abandons the
                // round immediately.
                if let Ok(()) | Err(mpsc::TryRecvError::Disconnected) = stopped.try_recv() {
                    abandoned.store(true, Ordering::SeqCst);
                    return;
                }
                match resulted.recv_timeout(Duration::from_millis(200)) {
                    Ok(Ok(())) => {
                        outstanding = outstanding.saturating_sub(1);
                    }
                    Ok(Err(())) => {
                        outstanding = outstanding.saturating_sub(1);
                        err_count = err_count.saturating_add(1);
                    }
                    Err(mpsc::RecvTimeoutError::Timeout) => {}
                    // Every round sender is gone: whatever did not
                    // report counts as failed.
                    Err(mpsc::RecvTimeoutError::Disconnected) => {
                        err_count = err_count.saturating_add(outstanding);
                        break;
                    }
                }
            }

            let need_more = addr_manager
                .lock()
                .expect("addrmgr mutex poisoned")
                .need_more_addresses();
            if err_count < seeders.len() || !need_more {
                return;
            }

            // Wait out the backoff unless shutdown arrives first.
            match stopped.recv_timeout(backoff) {
                Err(mpsc::RecvTimeoutError::Timeout) => {}
                Ok(()) | Err(mpsc::RecvTimeoutError::Disconnected) => return,
            }
            if backoff < Duration::from_secs(10) {
                backoff = backoff.saturating_add(Duration::from_secs(1));
            }
        }
    });
    SeederBoot {
        stop,
        thread: Some(thread),
    }
}

/// One seeder's query, on that seeder's own thread (dcrd
/// `querySeeders`'s `seed` goroutine): the request, dcrd's line for a
/// failure, and, when the seeder returned addresses, the source lookup
/// and the addition.  The lookup is a Tor RESOLVE of up to a minute
/// under `--proxy`, so it stays off the retry loop, which answers a
/// stop at once.  The outcome counts toward the round's failures.
fn seed<T: SeederTransport>(
    seeder: &str,
    transport: &mut T,
    filters: &HttpsSeederFilters,
    addr_manager: &Arc<Mutex<AddrManager>>,
    lookup: &dyn Fn(&str) -> Result<Vec<std::net::IpAddr>, String>,
    abandoned: &AtomicBool,
) -> Result<(), ()> {
    let addrs = match seed_addrs(seeder, transport, &mut SystemSeedEnv, filters) {
        Ok(addrs) => addrs,
        Err(e) => {
            log_seeder_error(seeder, &e);
            return Err(());
        }
    };

    // Nothing to do if the seeder didn't return any addresses, or once
    // the round has been abandoned.
    if addrs.is_empty() || abandoned.load(Ordering::SeqCst) {
        return Ok(());
    }
    add_seeded(addr_manager, seeder, addrs, lookup);
    Ok(())
}

/// dcrd `querySeeders`'s line for a seeder whose query failed
/// (`server.go:3368`), at info level under SRVR.  `seed_addrs` has
/// `SeedAddrs`'s own texts for a bad status and an unparsable body; a
/// transport failure carries the port's HTTP client's text where dcrd's
/// carries Go's `http.Client`'s.
fn log_seeder_error(seeder: &str, err: &str) {
    let line = format!("seeder '{seeder}' error: {err}");
    #[cfg(test)]
    SEEDER_ERROR_LINES
        .lock()
        .expect("seeder error lines poisoned")
        .push(line.clone());
    crate::logging::info("SRVR", &line);
}

/// The [`log_seeder_error`] lines, which the tests read: the log writes
/// straight to stdout, and the seeder threads are the test's own.
#[cfg(test)]
static SEEDER_ERROR_LINES: Mutex<Vec<String>> = Mutex::new(Vec::new());

/// Add a seeder's discovered addresses with the seeder's resolved IP
/// as their source, falling back to the first returned address when
/// the lookup fails right after succeeding (dcrd `querySeeders`'s
/// source selection over `dcrdLookup(seeder)`).
fn add_seeded(
    addr_manager: &Arc<Mutex<AddrManager>>,
    seeder: &str,
    addrs: Vec<dcroxide_wire::NetAddress>,
    lookup: &dyn Fn(&str) -> Result<Vec<std::net::IpAddr>, String>,
) {
    const HTTPS_PORT: u16 = 443;
    let addresses = crate::server::wire_to_addrmgr_net_addresses(&addrs);
    let src = lookup(seeder)
        .ok()
        .and_then(|ips| ips.first().copied())
        .and_then(|ip| {
            let socket = std::net::SocketAddr::new(ip, HTTPS_PORT);
            crate::peerconn::net_address_from_socket(socket, Default::default()).ok()
        })
        .map(|wire| crate::server::wire_to_addrmgr_net_address(&wire))
        .unwrap_or_else(|| addresses[0].clone());
    addr_manager
        .lock()
        .expect("addrmgr mutex poisoned")
        .add_addresses(&addresses, &src);
}

/// The interval between periodic address-book dumps (dcrd addrmgr
/// `dumpAddressInterval`).
pub const DUMP_ADDRESS_INTERVAL: Duration = Duration::from_secs(10 * 60);

/// The running address-book dump ticker; dropping the stop sender
/// through [`AddressDump::shutdown`] ends the loop.
pub struct AddressDump {
    stop: mpsc::Sender<()>,
    join: Option<JoinHandle<()>>,
}

impl AddressDump {
    /// Stop the ticker and wait for it (the daemon's final `savePeers`
    /// runs separately at shutdown, like dcrd's address handler saving
    /// once more after its loop breaks).
    pub fn shutdown(mut self) {
        let _ = self.stop.send(());
        if let Some(join) = self.join.take() {
            let _ = join.join();
        }
    }
}

/// Start the periodic address-book dump (the ticker half of dcrd
/// addrmgr's `addressHandler`): every interval the shared manager
/// saves its peers file — a no-op when nothing changed, exactly
/// dcrd's `savePeers` dirty gate.
pub fn start_address_dump(
    addr_manager: Arc<Mutex<AddrManager>>,
    interval: Duration,
) -> AddressDump {
    let (stop, stopped) = mpsc::channel::<()>();
    let join = thread::spawn(move || {
        // A stop signal or a dropped sender ends the loop; a timeout
        // is the tick.
        while let Err(mpsc::RecvTimeoutError::Timeout) = stopped.recv_timeout(interval) {
            if let Err(e) = addr_manager
                .lock()
                .expect("addr manager mutex poisoned")
                .save_peers()
            {
                // dcrd's savePeers logs and carries on.
                crate::logging::error("AMGR", &format!("Unable to save peers: {e}"));
            }
        }
    });
    AddressDump {
        stop,
        join: Some(join),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A deadline far enough out that the parse tests never hit it.
    fn far_deadline() -> Instant {
        Instant::now()
            .checked_add(Duration::from_secs(60))
            .expect("deadline")
    }

    #[test]
    fn seeder_url_splits_scheme_host_port_path() {
        let u = parse_seeder_url("https://dnsseed.decred.org/api/addrs?services=1").expect("url");
        assert!(u.tls);
        assert_eq!(u.host, "dnsseed.decred.org");
        assert_eq!(u.port, 443, "https defaults to 443");
        assert_eq!(u.path_and_query, "/api/addrs?services=1");

        let u = parse_seeder_url("http://seed.example:8080/x").expect("url");
        assert!(!u.tls);
        assert_eq!(u.host, "seed.example");
        assert_eq!(u.port, 8080);

        // No path defaults to "/", and http defaults to 80.
        let u = parse_seeder_url("http://seed.example").expect("url");
        assert_eq!(u.port, 80);
        assert_eq!(u.path_and_query, "/");

        assert!(parse_seeder_url("ftp://seed.example/").is_err());
        assert!(parse_seeder_url("no-scheme").is_err());
    }

    #[test]
    fn http_response_reads_status_and_body() {
        let raw = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"a\":1}";
        let (status, body) = read_http_response(&raw[..], far_deadline()).expect("parse");
        assert_eq!(status, 200);
        assert_eq!(body, b"{\"a\":1}");

        // A non-200 status is surfaced (the seeder logic inspects it).
        let raw = b"HTTP/1.1 503 Service Unavailable\r\n\r\n";
        let (status, body) = read_http_response(&raw[..], far_deadline()).expect("parse");
        assert_eq!(status, 503);
        assert!(body.is_empty());

        // A response with no header terminator is an error, not a panic.
        assert!(read_http_response(&b"garbage"[..], far_deadline()).is_err());
    }

    /// The direct seeder transport never takes a proxy from the process
    /// environment: dcrd's seeder client is a bare `http.Transport` whose
    /// nil `Proxy` never reads it.  The environment is per process and
    /// the workspace forbids the `unsafe` `set_var`, so the check runs in
    /// a child copy of this test binary started with the variables set.
    #[test]
    fn ureq_transport_ignores_the_proxy_environment() {
        let out = std::process::Command::new(std::env::current_exe().expect("test binary"))
            .args([
                "--exact",
                "seeding::tests::ureq_transport_proxy_child",
                "--nocapture",
            ])
            .env("DCROXIDE_SEEDER_PROXY_CHILD", "1")
            .env("ALL_PROXY", "http://127.0.0.1:9")
            .env("HTTPS_PROXY", "http://127.0.0.1:9")
            .env("HTTP_PROXY", "http://127.0.0.1:9")
            .env_remove("NO_PROXY")
            .env_remove("no_proxy")
            .output()
            .expect("run the child test");
        assert!(out.status.success(), "{out:?}");
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(stdout.contains("seeder-proxy=none;"), "{stdout}");
    }

    /// The child half of `ureq_transport_ignores_the_proxy_environment`.
    #[test]
    fn ureq_transport_proxy_child() {
        if std::env::var_os("DCROXIDE_SEEDER_PROXY_CHILD").is_none() {
            return;
        }
        assert!(
            ureq::Proxy::try_from_env().is_some(),
            "the child's environment names a proxy ureq would pick up"
        );
        let transport = UreqTransport::new();
        assert!(
            transport.agent.config().proxy().is_none(),
            "the seeder transport must dial directly, as dcrd's does"
        );
        assert!(
            transport.agent.config().https_only(),
            "the seeder transport must require HTTPS"
        );
        assert_eq!(
            transport.agent.config().max_redirects(),
            0,
            "the seeder transport must not follow redirects"
        );
        println!("seeder-proxy=none;");
    }

    /// A transport answering every request with the scripted status and
    /// body.
    struct Scripted {
        status: u32,
        body: Vec<u8>,
    }

    impl SeederTransport for Scripted {
        fn get(&mut self, _url: &str) -> Result<(u32, Vec<u8>), String> {
            Ok((self.status, self.body.clone()))
        }
    }

    /// dcrd's `querySeeders` logs every failed seeder at info level
    /// under SRVR, naming it and the error (`server.go:3366-3370`).  The
    /// port counted the failure and printed nothing, so a node that could
    /// not reach its seeders retried in silence.
    #[test]
    fn a_failed_seeder_logs_dcrds_line() {
        let dir = tempfile::tempdir().expect("temp dir");
        let addr_manager = Arc::new(Mutex::new(AddrManager::new(dir.path())));
        let seeder = "seed-503.dcroxide.invalid";
        let boot = start_seeding_with_lookup(
            vec![seeder.to_string()],
            addr_manager,
            1,
            || Scripted {
                status: 503,
                body: Vec::new(),
            },
            |_: &str| Err("no lookup in tests".to_string()),
        );
        let want = format!(
            "seeder '{seeder}' error: seeder {seeder} returned invalid status code '503': \
             Service Unavailable"
        );
        let deadline = Instant::now() + Duration::from_secs(5);
        let logged = loop {
            let logged = SEEDER_ERROR_LINES
                .lock()
                .expect("seeder error lines")
                .contains(&want);
            if logged || Instant::now() >= deadline {
                break logged;
            }
            thread::sleep(Duration::from_millis(20));
        };
        boot.shutdown();
        assert!(logged, "missing {want:?}");
    }

    /// dcrd resolves a seeder's host for the source address inside that
    /// seeder's goroutine (`server.go:3381-3386`) and never waits for
    /// `querySeeders`.  The port ran the lookup on the retry loop's own
    /// thread, which the shutdown joins, so under `--proxy` a stalled Tor
    /// RESOLVE held the daemon's shutdown for up to a minute per seeder.
    #[test]
    fn a_stalled_seeder_lookup_does_not_hold_the_shutdown() {
        let dir = tempfile::tempdir().expect("temp dir");
        let addr_manager = Arc::new(Mutex::new(AddrManager::new(dir.path())));
        let body = br#"{"host":"8.8.8.5:19108","services":1,"pver":6}"#.to_vec();
        let (asked, asked_rx) = mpsc::channel();
        let (release, released) = mpsc::channel::<()>();
        let released = Mutex::new(released);
        let boot = start_seeding_with_lookup(
            vec!["seed-stall.dcroxide.invalid".to_string()],
            Arc::clone(&addr_manager),
            1,
            move || Scripted {
                status: 200,
                body: body.clone(),
            },
            move |_: &str| {
                let _ = asked.send(());
                let _ = released
                    .lock()
                    .expect("release")
                    .recv_timeout(Duration::from_secs(10));
                Ok(vec!["192.0.2.44".parse().expect("ip")])
            },
        );
        asked_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("the seeder's lookup starts");

        let (done, finished) = mpsc::channel();
        thread::spawn(move || {
            let started = Instant::now();
            boot.shutdown();
            let _ = done.send(started.elapsed());
        });
        let elapsed = finished.recv_timeout(Duration::from_secs(3));
        let _ = release.send(());
        let elapsed = elapsed.expect("the shutdown must not wait on the seeder's lookup");
        assert!(elapsed < Duration::from_secs(2), "{elapsed:?}");

        // The seeder's thread still finishes its work once the lookup
        // answers, as dcrd's goroutine does.
        let deadline = Instant::now() + Duration::from_secs(5);
        while addr_manager
            .lock()
            .expect("addrmgr")
            .known_address("8.8.8.5:19108")
            .is_none()
        {
            assert!(Instant::now() < deadline, "the seeded address never landed");
            thread::sleep(Duration::from_millis(20));
        }
    }

    /// A proxied seeder request is bounded as a whole by its deadline,
    /// as dcrd's per-seeder `context.WithTimeout` bounds it.  The server
    /// here trickles its TLS handshake a byte every 50 ms, well inside
    /// any per-read socket timeout; the request must still fail at the
    /// deadline rather than hold the seeder thread, and with it the
    /// seeding round's retry, for as long as the trickle lasts.
    #[test]
    fn proxied_tls_handshake_is_bounded_by_the_deadline() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().expect("local addr").port();
        thread::spawn(move || {
            let Ok((mut conn, _)) = listener.accept() else {
                return;
            };
            let mut hello = [0u8; 1024];
            let _ = conn.read(&mut hello);
            // A handshake record header announcing a 4 KiB body, which
            // then arrives one byte at a time.
            if conn.write_all(&[0x16, 0x03, 0x03, 0x10, 0x00]).is_err() {
                return;
            }
            let started = Instant::now();
            while started.elapsed() < Duration::from_secs(30) {
                thread::sleep(Duration::from_millis(50));
                if conn.write_all(&[0x00]).is_err() {
                    return;
                }
            }
        });

        let (done, finished) = mpsc::channel();
        thread::spawn(move || {
            let mut transport = ProxySeederTransport {
                timeout: Duration::from_millis(800),
                ..ProxySeederTransport::new(crate::socks::NodeDialer::direct())
            };
            let started = Instant::now();
            let result = transport.get(&format!("https://127.0.0.1:{port}/api/addrs"));
            let _ = done.send((result, started.elapsed()));
        });
        let (result, elapsed) = finished
            .recv_timeout(Duration::from_secs(10))
            .expect("the request must end at its deadline, not ride the trickle");
        assert!(result.is_err(), "{result:?}");
        assert!(elapsed < Duration::from_secs(5), "{elapsed:?}");
    }

    /// Each seeder transport trusts the roots its constructor names and
    /// nothing besides, `webpki-roots` for the daemon's and the given
    /// certificates alone for the interop tests', and hands its TLS client
    /// [`seeder_crypto_provider`]'s suites, groups and verification
    /// schemes whichever roots it has.  The TLS interop matrix reaches a
    /// local seeder through the second constructor alone, and no chain a
    /// test can serve tells a public root's presence.
    #[test]
    fn seeder_transports_trust_their_roots_alone_on_one_provider() {
        use rustls::pki_types::pem::PemObject;

        let dir = tempfile::tempdir().expect("temp dir");
        let (cert_pem, _) = crate::rpcrun::load_or_generate_cert_pair(
            &dir.path().join("rpc.cert"),
            &dir.path().join("rpc.key"),
            &[],
            dcroxide_certgen::Curve::P256,
        )
        .expect("a cert pair");
        let cert = CertificateDer::from_pem_slice(&cert_pem).expect("a certificate");
        let roots = [cert.clone()];
        let anchor = webpki::anchor_from_trusted_cert(&cert)
            .expect("an anchor")
            .to_owned();

        type Lists = (Vec<u16>, Vec<u16>, Vec<rustls::SignatureScheme>);
        let lists = |provider: &rustls::crypto::CryptoProvider| -> Lists {
            (
                provider
                    .cipher_suites
                    .iter()
                    .map(|suite| u16::from(suite.suite()))
                    .collect(),
                provider
                    .kx_groups
                    .iter()
                    .map(|group| u16::from(group.name()))
                    .collect(),
                provider
                    .signature_verification_algorithms
                    .supported_schemes(),
            )
        };
        let want = lists(&seeder_crypto_provider());

        let tested = UreqTransport::with_root_certs(&roots);
        let daemon = UreqTransport::new();
        match tested.agent.config().tls_config().root_certs() {
            ureq::tls::RootCerts::Specific(certs) => {
                let ders: Vec<&[u8]> = certs.iter().map(|c| c.der()).collect();
                assert_eq!(ders, [cert.as_ref()]);
            }
            other => panic!("ureq, the given roots: {other:?}"),
        }
        assert!(matches!(
            daemon.agent.config().tls_config().root_certs(),
            ureq::tls::RootCerts::WebPki
        ));
        for (what, transport) in [("given roots", &tested), ("webpki-roots", &daemon)] {
            let provider = transport
                .agent
                .config()
                .tls_config()
                .unversioned_rustls_crypto_provider()
                .as_ref()
                .unwrap_or_else(|| panic!("ureq, {what}: no provider handed over"));
            assert_eq!(lists(provider), want, "ureq, {what}");
        }

        assert_eq!(SeederRoots::Certs(&roots).store().roots, [anchor]);
        assert_eq!(
            SeederRoots::WebPki.store().roots.len(),
            webpki_roots::TLS_SERVER_ROOTS.len()
        );
        let direct = crate::socks::NodeDialer::direct;
        let tested = ProxySeederTransport::with_root_certs(direct(), &roots);
        let daemon = ProxySeederTransport::new(direct());
        for (what, transport) in [("given roots", &tested), ("webpki-roots", &daemon)] {
            assert_eq!(
                lists(transport.tls.crypto_provider()),
                want,
                "proxy, {what}"
            );
        }
    }
}
