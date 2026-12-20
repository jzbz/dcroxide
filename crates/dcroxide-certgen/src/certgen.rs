// SPDX-License-Identifier: ISC
//! TLS certificate pair generation (dcrd certgen `certgen.go` and
//! `certgen_ed25519.go`).

// Bounded assembly arithmetic over small buffers.
#![allow(clippy::arithmetic_side_effects)]

use p256::ecdsa::signature::Signer;
use p256::elliptic_curve::zeroize::{Zeroize, Zeroizing};

use crate::x509::{SigAlg, Template};
use crate::{der, pem, punycode, x509};

/// End of ASN.1 UTCTime: 2049-12-31 23:59:59 UTC (Go `endOfTime`).
const END_OF_TIME_UNIX: i64 = 2_524_607_999;

/// The elliptic curves dcrd's configuration accepts for TLS key
/// generation (`--tlscurve`: P-256, P-384, or P-521).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Curve {
    /// NIST P-256.
    P256,
    /// NIST P-384.
    P384,
    /// NIST P-521 (the default).
    P521,
}

/// The environment certgen draws on: the wall clock, key and serial
/// randomness, and the machine identity.  dcrd reads these from
/// `time.Now`, `crypto/rand`, `os.Hostname`, and
/// `net.InterfaceAddrs`; the daemon supplies those sources and tests
/// script them.
pub trait CertEnv {
    /// The current time in unix seconds.
    fn now_unix(&mut self) -> i64;
    /// A fresh Ed25519 seed.
    fn ed25519_seed(&mut self) -> [u8; 32];
    /// A fresh private scalar for the curve (32 bytes for P-256, 48
    /// for P-384, 66 for P-521).
    fn ec_private_scalar(&mut self, curve: Curve) -> Vec<u8>;
    /// The big-endian magnitude of a fresh serial number below 2^128
    /// (dcrd `rand.BigInt`).
    fn serial_bytes(&mut self) -> Vec<u8>;
    /// The machine hostname (Go `os.Hostname`).
    fn hostname(&mut self) -> Result<String, String>;
    /// The system's interface addresses in Go's `net.Addr.String`
    /// CIDR forms (Go `net.InterfaceAddrs`).
    fn interface_addrs(&mut self) -> Result<Vec<String>, String>;
}

/// A generated PEM-encoded certificate and key pair.
pub struct CertPair {
    /// The PEM-encoded certificate.
    pub cert: Vec<u8>,
    /// The PEM-encoded private key.
    pub key: Vec<u8>,
}

fn is_ascii_str(s: &str) -> bool {
    // dcrd `isASCII`: every rune within 7-bit ASCII.
    s.chars().all(|c| (c as u32) <= 0x7f)
}

/// Parse an IP like Go's `net.ParseIP`, normalized to 16 bytes.
fn parse_ip(host: &str) -> Option<[u8; 16]> {
    match host.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(v4)) => {
            let mut ip = [0u8; 16];
            ip[10] = 0xff;
            ip[11] = 0xff;
            ip[12..16].copy_from_slice(&v4.octets());
            Some(ip)
        }
        Ok(std::net::IpAddr::V6(v6)) => Some(v6.octets()),
        Err(_) => None,
    }
}

/// The address part of a CIDR like Go's `net.ParseCIDR` (invalid
/// forms are skipped by the caller exactly as dcrd skips them).
fn parse_cidr_ip(s: &str) -> Option<[u8; 16]> {
    let (ip_str, mask_str) = s.rsplit_once('/')?;
    let ip = parse_ip(ip_str)?;
    let bits: u32 = mask_str.parse().ok()?;
    let max = if ip_str.contains(':') { 128 } else { 32 };
    if bits > max {
        return None;
    }
    Some(ip)
}

/// The host part of Go's `net.SplitHostPort`, or `None` where Go returns
/// an error (the caller then keeps the original string, as dcrd does).
fn split_host(host_str: &str) -> Option<String> {
    // The port starts after the last colon.
    let i = host_str.rfind(':')?;
    let (host, j, k) = if host_str.starts_with('[') {
        // Expect the first ']' just before the last ':'.
        let end = host_str.find(']')?;
        if end + 1 != i {
            // No port after the ']', or not only one colon before it.
            return None;
        }
        (&host_str[1..end], 1, end + 1)
    } else {
        let host = &host_str[..i];
        if host.contains(':') {
            return None;
        }
        (host, 0, 0)
    };
    // A stray bracket anywhere else, the port included.
    if host_str[j..].contains('[') || host_str[k..].contains(']') {
        return None;
    }
    Some(host.to_string())
}

/// The shared host and address gathering both generators perform.
/// `use_idna` selects the ECDSA variant's behavior, which converts
/// non-ASCII names with Go's `idna.ToASCII` (see [`punycode`]); the
/// Ed25519 variant uses names as-is.
type GatheredHosts = (String, Vec<String>, Vec<[u8; 16]>);

fn gather_hosts<E: CertEnv>(
    env: &mut E,
    extra_hosts: &[String],
    use_idna: bool,
) -> Result<GatheredHosts, String> {
    let mut host = env.hostname()?;
    if use_idna && !is_ascii_str(&host) {
        host = punycode::to_ascii(&host)?;
    }

    let mut ip_addresses: Vec<[u8; 16]> = vec![
        parse_ip("127.0.0.1").expect("localhost v4"),
        parse_ip("::1").expect("localhost v6"),
    ];
    let mut dns_names = vec![host.clone()];
    if host != "localhost" {
        dns_names.push("localhost".to_string());
    }

    let add_ip = |ip_addresses: &mut Vec<[u8; 16]>, ip_addr: [u8; 16]| {
        for ip in ip_addresses.iter() {
            if *ip == ip_addr {
                return;
            }
        }
        ip_addresses.push(ip_addr);
    };
    let add_host = |dns_names: &mut Vec<String>, host: &str| {
        for dns_name in dns_names.iter() {
            if host == dns_name {
                return;
            }
        }
        let mut host = host.to_string();
        if use_idna && !is_ascii_str(&host) {
            match punycode::to_ascii(&host) {
                Ok(converted) => host = converted,
                Err(_) => return,
            }
        }
        dns_names.push(host);
    };

    for a in env.interface_addrs()? {
        if let Some(ip) = parse_cidr_ip(&a) {
            add_ip(&mut ip_addresses, ip);
        }
    }

    for host_str in extra_hosts {
        let host = split_host(host_str).unwrap_or_else(|| host_str.clone());
        match parse_ip(&host) {
            Some(ip) => add_ip(&mut ip_addresses, ip),
            None => add_host(&mut dns_names, &host),
        }
    }

    Ok((host, dns_names, ip_addresses))
}

fn build_template<E: CertEnv>(
    env: &mut E,
    now: i64,
    organization: &str,
    valid_until_unix: i64,
    extra_hosts: &[String],
    use_idna: bool,
) -> Result<Template, String> {
    // End of ASN.1 time.
    let valid_until = valid_until_unix.min(END_OF_TIME_UNIX);
    let serial = env.serial_bytes();
    let (host, dns_names, ip_addresses) = gather_hosts(env, extra_hosts, use_idna)?;

    Ok(Template {
        serial,
        organization: organization.to_string(),
        common_name: host,
        not_before_unix: now - 24 * 3600,
        not_after_unix: valid_until,
        dns_names,
        ip_addresses,
    })
}

/// The DER-level output of a generation, exposed for the frozen
/// vectors.
#[doc(hidden)]
pub struct CertParts {
    pub cert_der: Vec<u8>,
    pub tbs_der: Vec<u8>,
    pub key_der: Vec<u8>,
}

impl Drop for CertParts {
    fn drop(&mut self) {
        self.key_der.zeroize();
    }
}

/// Generate a new PEM-encoded x.509 certificate pair with new ECDSA
/// keys (dcrd `NewTLSCertPair`).
pub fn new_tls_cert_pair<E: CertEnv>(
    env: &mut E,
    curve: Curve,
    organization: &str,
    valid_until_unix: i64,
    extra_hosts: &[String],
) -> Result<CertPair, String> {
    let parts = new_tls_cert_pair_parts(env, curve, organization, valid_until_unix, extra_hosts)?;
    Ok(CertPair {
        cert: pem::encode("CERTIFICATE", &parts.cert_der),
        key: pem::encode("EC PRIVATE KEY", &parts.key_der),
    })
}

#[doc(hidden)]
pub fn new_tls_cert_pair_parts<E: CertEnv>(
    env: &mut E,
    curve: Curve,
    organization: &str,
    valid_until_unix: i64,
    extra_hosts: &[String],
) -> Result<CertParts, String> {
    // dcrd checks the expiry, then generates the key, then draws the
    // serial and gathers the hosts.
    let now = env.now_unix();
    if valid_until_unix < now {
        return Err("validUntil would create an already-expired certificate".to_string());
    }
    // Rejection sampling, which the caller cannot do for itself: a
    // uniform draw of the curve's byte length can land at or above the
    // group order, and `from_slice` then refuses it.  For P-521 the
    // order is just under 2^521 against a 66-byte (2^528) draw, so about
    // 99.2% of draws are refused -- a single draw would fail to generate
    // a certificate almost every time.  P-256's order is close enough to
    // 2^256 that a rejection is vanishingly rare, which is why this was
    // invisible while the curve was hardcoded.
    let scalar = loop {
        let candidate = Zeroizing::new(env.ec_private_scalar(curve));
        let accepted = match curve {
            Curve::P256 => p256::ecdsa::SigningKey::from_slice(&candidate).is_ok(),
            Curve::P384 => p384::ecdsa::SigningKey::from_slice(&candidate).is_ok(),
            Curve::P521 => p521::ecdsa::SigningKey::from_slice(&candidate).is_ok(),
        };
        if accepted {
            break candidate;
        }
    };
    let template = build_template(env, now, organization, valid_until_unix, extra_hosts, true)?;

    match curve {
        Curve::P256 => {
            let key = p256::ecdsa::SigningKey::from_slice(&scalar)
                .map_err(|e| format!("invalid P-256 scalar: {e}"))?;
            let public = key.verifying_key().to_sec1_point(false).as_bytes().to_vec();
            let alg = SigAlg::EcdsaP256;
            let tbs = x509::build_tbs(&template, &alg, &public)?;
            let sig: p256::ecdsa::Signature = key.sign(&tbs);
            let cert_der = x509::assemble(&tbs, &alg, sig.to_der().as_bytes());
            let key_der = sec1_key(&scalar, 32, &[1, 2, 840, 10045, 3, 1, 7], &public);
            Ok(CertParts {
                cert_der,
                tbs_der: tbs,
                key_der,
            })
        }
        Curve::P384 => {
            let key = p384::ecdsa::SigningKey::from_slice(&scalar)
                .map_err(|e| format!("invalid P-384 scalar: {e}"))?;
            let public = key.verifying_key().to_sec1_point(false).as_bytes().to_vec();
            let alg = SigAlg::EcdsaP384;
            let tbs = x509::build_tbs(&template, &alg, &public)?;
            let sig: p384::ecdsa::Signature = key.sign(&tbs);
            let cert_der = x509::assemble(&tbs, &alg, sig.to_der().as_bytes());
            let key_der = sec1_key(&scalar, 48, &[1, 3, 132, 0, 34], &public);
            Ok(CertParts {
                cert_der,
                tbs_der: tbs,
                key_der,
            })
        }
        Curve::P521 => {
            let key = p521::ecdsa::SigningKey::from_slice(&scalar)
                .map_err(|e| format!("invalid P-521 scalar: {e}"))?;
            let public = p521::ecdsa::VerifyingKey::from(&key)
                .to_sec1_point(false)
                .as_bytes()
                .to_vec();
            let alg = SigAlg::EcdsaP521;
            let tbs = x509::build_tbs(&template, &alg, &public)?;
            let sig: p521::ecdsa::Signature = key.sign(&tbs);
            let cert_der = x509::assemble(&tbs, &alg, sig.to_der().as_bytes());
            let key_der = sec1_key(&scalar, 66, &[1, 3, 132, 0, 35], &public);
            Ok(CertParts {
                cert_der,
                tbs_der: tbs,
                key_der,
            })
        }
    }
}

/// Generate a new PEM-encoded x.509 certificate pair with new Ed25519
/// keys (dcrd `NewEd25519TLSCertPair`).
pub fn new_ed25519_tls_cert_pair<E: CertEnv>(
    env: &mut E,
    organization: &str,
    valid_until_unix: i64,
    extra_hosts: &[String],
) -> Result<CertPair, String> {
    let parts = new_ed25519_tls_cert_pair_parts(env, organization, valid_until_unix, extra_hosts)?;
    Ok(CertPair {
        cert: pem::encode("CERTIFICATE", &parts.cert_der),
        key: pem::encode("PRIVATE KEY", &parts.key_der),
    })
}

#[doc(hidden)]
pub fn new_ed25519_tls_cert_pair_parts<E: CertEnv>(
    env: &mut E,
    organization: &str,
    valid_until_unix: i64,
    extra_hosts: &[String],
) -> Result<CertParts, String> {
    let now = env.now_unix();
    if valid_until_unix < now {
        return Err("validUntil would create an already-expired certificate".to_string());
    }
    let seed = Zeroizing::new(env.ed25519_seed());
    // The Ed25519 variant performs no IDNA conversion, so a non-ASCII
    // hostname flows into the SAN and fails certificate creation.
    let template = build_template(env, now, organization, valid_until_unix, extra_hosts, false)?;

    let secret = dcroxide_dcrec::edwards::SecretKey::from_seed(*seed);
    let public = secret.public_key().serialize().to_vec();
    let alg = SigAlg::Ed25519;
    let tbs = x509::build_tbs(&template, &alg, &public)?;
    let sig = dcroxide_dcrec::edwards::sign(&secret, &tbs);
    let cert_der = x509::assemble(&tbs, &alg, &sig.serialize());
    let key_der = pkcs8_ed25519_key(&seed);
    Ok(CertParts {
        cert_der,
        tbs_der: tbs,
        key_der,
    })
}

/// RFC 5915 ECPrivateKey encoding (Go `x509.MarshalECPrivateKey`).
fn sec1_key(scalar: &[u8], key_len: usize, curve_oid: &[u64], public: &[u8]) -> Vec<u8> {
    let mut padded = Zeroizing::new(vec![0u8; key_len.saturating_sub(scalar.len())]);
    padded.extend_from_slice(scalar);
    let key_octet = Zeroizing::new(der::octet_string(&padded));
    let mut body = Zeroizing::new(Vec::new());
    body.extend_from_slice(&der::integer_u64(1));
    body.extend_from_slice(&key_octet);
    body.extend_from_slice(&der::context(0, &der::oid(curve_oid)));
    body.extend_from_slice(&der::context(1, &der::bit_string(public)));
    der::sequence(&body)
}

/// PKCS#8 encoding of an Ed25519 private key (Go
/// `x509.MarshalPKCS8PrivateKey`).
fn pkcs8_ed25519_key(seed: &[u8; 32]) -> Vec<u8> {
    let inner = Zeroizing::new(der::octet_string(seed));
    let outer = Zeroizing::new(der::octet_string(&inner));
    let mut body = Zeroizing::new(Vec::new());
    body.extend_from_slice(&der::integer_u64(0));
    body.extend_from_slice(&der::sequence(&der::oid(&[1, 3, 101, 112])));
    body.extend_from_slice(&outer);
    der::sequence(&body)
}

#[cfg(test)]
mod tests {
    use super::split_host;

    /// Go `net.SplitHostPort`'s host, or `None` where it errors.
    #[test]
    fn split_host_matches_go() {
        for (input, want) in [
            ("example.org:9108", Some("example.org")),
            ("[2001:db8::5]:9108", Some("2001:db8::5")),
            ("[::1]:", Some("::1")),
            (":9108", Some("")),
            ("example.org", None),
            ("::1", None),
            ("[::1]", None),
            ("[::1]80", None),
            ("[::1]:80:81", None),
            ("[::1:80", None),
            // Stray brackets: Go refuses these ("unexpected '['" and
            // "unexpected ']'"), where the host used to be cut out anyway.
            ("[::1]:80]", None),
            ("[[::1]:80", None),
            ("a:8[0", None),
            ("a:8]0", None),
            ("a]:80", None),
        ] {
            assert_eq!(split_host(input).as_deref(), want, "{input}");
        }
    }

    /// `51fd11f7`: `--tlscurve=P-384` generates a P-384 SEC 1 key and
    /// ECDSA-SHA384 self-signed certificate pair.
    #[test]
    fn p384_cert_pair_generates_and_verifies() {
        use super::{CertEnv, Curve, new_tls_cert_pair, new_tls_cert_pair_parts};
        use p384::ecdsa::signature::Verifier;

        struct FixedEnv;
        impl CertEnv for FixedEnv {
            fn now_unix(&mut self) -> i64 {
                1_700_000_000
            }
            fn ed25519_seed(&mut self) -> [u8; 32] {
                [1u8; 32]
            }
            fn ec_private_scalar(&mut self, curve: Curve) -> Vec<u8> {
                assert_eq!(curve, Curve::P384);
                (0..48u8).map(|i| 0x11u8.wrapping_add(i)).collect()
            }
            fn serial_bytes(&mut self) -> Vec<u8> {
                vec![0x01, 0x02, 0x03, 0x04]
            }
            fn hostname(&mut self) -> Result<String, String> {
                Ok("localhost".to_string())
            }
            fn interface_addrs(&mut self) -> Result<Vec<String>, String> {
                Ok(Vec::new())
            }
        }

        let mut env = FixedEnv;
        let parts = new_tls_cert_pair_parts(&mut env, Curve::P384, "dcrd", 1_800_000_000, &[])
            .expect("p384");
        // Verify PEM encoding wraps both DER blobs cleanly.
        let pair =
            new_tls_cert_pair(&mut env, Curve::P384, "dcrd", 1_800_000_000, &[]).expect("pem");
        assert!(pair.cert.starts_with(b"-----BEGIN CERTIFICATE-----\n"));
        assert!(pair.key.starts_with(b"-----BEGIN EC PRIVATE KEY-----\n"));

        // Verify the P-384 OID (1.3.132.0.34 -> 06 05 2b 81 04 00 22) is
        // embedded in both the certificate SPKI and the SEC 1 key, and
        // verify the self-signature.
        let p384_oid = [0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22];
        assert!(parts.tbs_der.windows(p384_oid.len()).any(|w| w == p384_oid));
        assert!(parts.key_der.windows(p384_oid.len()).any(|w| w == p384_oid));

        // Signature BIT STRING is at the end of cert_der; extract its DER bytes.
        let sig_alg = crate::x509::SigAlg::EcdsaP384.signature_algorithm();
        let after_alg = parts
            .cert_der
            .windows(sig_alg.len())
            .rposition(|w| w == sig_alg.as_slice())
            .expect("sigAlg in cert")
            + sig_alg.len();
        let bit_string = &parts.cert_der[after_alg..];
        assert_eq!(bit_string[0], 0x03);
        let (hdr_len, content_len) = if bit_string[1] < 0x80 {
            (2, bit_string[1] as usize)
        } else {
            let n = (bit_string[1] & 0x7f) as usize;
            let mut len = 0usize;
            for &b in &bit_string[2..2 + n] {
                len = (len << 8) | (b as usize);
            }
            (2 + n, len)
        };
        assert_eq!(bit_string[hdr_len], 0x00); // unused bits
        let sig_der = &bit_string[hdr_len + 1..hdr_len + content_len];

        let scalar = env.ec_private_scalar(Curve::P384);
        let key = p384::ecdsa::SigningKey::from_slice(&scalar).expect("scalar");
        let sig = p384::ecdsa::Signature::from_der(sig_der).expect("der sig");
        key.verifying_key()
            .verify(&parts.tbs_der, &sig)
            .expect("p384 self-signature verifies");
    }
}
