//! Just enough ASN.1 DER to write certificate signing requests and ACME challenge certificates,
//! and to read the validity period of a certificate.

use std::net::IpAddr;

use ring::rand::SystemRandom;
use ring::signature::{EcdsaKeyPair, KeyPair};

use crate::rfc3339;

const SEQUENCE: u8 = 0x30;
const SET: u8 = 0x31;
const INTEGER: u8 = 0x02;
const OCTET_STRING: u8 = 0x04;
const UTC_TIME: u8 = 0x17;
const GENERALIZED_TIME: u8 = 0x18;

// Complete OBJECT IDENTIFIER encodings.
const OID_EC_PUBLIC_KEY: &[u8] = &[0x06, 7, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
const OID_P256: &[u8] = &[0x06, 8, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
const OID_ECDSA_SHA256: &[u8] = &[0x06, 8, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];
const OID_EXTENSION_REQUEST: &[u8] = &[0x06, 9, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x0e];
const OID_SUBJECT_ALT_NAME: &[u8] = &[0x06, 3, 0x55, 0x1d, 0x11];
const OID_ACME_IDENTIFIER: &[u8] = &[0x06, 8, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x01, 0x1f];
const OID_COMMON_NAME: &[u8] = &[0x06, 3, 0x55, 0x04, 0x03];

fn tlv(tag: u8, parts: &[&[u8]]) -> Vec<u8> {
    let len: usize = parts.iter().map(|p| p.len()).sum();
    let mut out = vec![tag];
    if len < 0x80 {
        out.push(len as u8);
    } else {
        let bytes = len.to_be_bytes();
        let skip = bytes.iter().take_while(|&&b| b == 0).count();
        out.push(0x80 | (bytes.len() - skip) as u8);
        out.extend_from_slice(&bytes[skip..]);
    }
    for p in parts {
        out.extend_from_slice(p);
    }
    out
}

fn bit_string(data: &[u8]) -> Vec<u8> {
    tlv(0x03, &[&[0], data])
}

/// The subjectAltName extension for domain names and IP addresses.
fn san_extension(names: &[String]) -> Vec<u8> {
    let names: Vec<u8> = names
        .iter()
        .flat_map(|n| match n.parse::<IpAddr>() {
            Ok(IpAddr::V4(ip)) => tlv(0x87, &[&ip.octets()]),
            Ok(IpAddr::V6(ip)) => tlv(0x87, &[&ip.octets()]),
            Err(_) => tlv(0x82, &[n.as_bytes()]),
        })
        .collect();
    tlv(SEQUENCE, &[OID_SUBJECT_ALT_NAME, &tlv(OCTET_STRING, &[&tlv(SEQUENCE, &[&names])])])
}

fn public_key_info(key: &EcdsaKeyPair) -> Vec<u8> {
    let alg = tlv(SEQUENCE, &[OID_EC_PUBLIC_KEY, OID_P256]);
    tlv(SEQUENCE, &[&alg, &bit_string(key.public_key().as_ref())])
}

/// Wraps `tbs` with its ECDSA P-256 SHA-256 signature.  `key` must use ASN.1 signatures.
fn signed(tbs: &[u8], key: &EcdsaKeyPair) -> crate::Result<Vec<u8>> {
    let sig = key.sign(&SystemRandom::new(), tbs).map_err(|_| "signing failed")?;
    Ok(tlv(SEQUENCE, &[tbs, &tlv(SEQUENCE, &[OID_ECDSA_SHA256]), &bit_string(sig.as_ref())]))
}

/// A PKCS#10 certificate signing request for `names`.
pub fn signing_request(names: &[String], key: &EcdsaKeyPair) -> crate::Result<Vec<u8>> {
    let extensions = tlv(SEQUENCE, &[&san_extension(names)]);
    let attribute = tlv(SEQUENCE, &[OID_EXTENSION_REQUEST, &tlv(SET, &[&extensions])]);
    let info = tlv(
        SEQUENCE,
        &[
            &tlv(INTEGER, &[&[0]]),
            &tlv(SEQUENCE, &[]), // Empty subject: the names are in subjectAltName.
            &public_key_info(key),
            &tlv(0xa0, &[&attribute]),
        ],
    );
    signed(&info, key)
}

/// The self-signed certificate that answers a TLS-ALPN-01 challenge (RFC 8737) for `name`.
/// `digest` is the SHA-256 of the key authorization.
pub fn challenge_certificate(name: &str, digest: &[u8], key: &EcdsaKeyPair, now_ms: i64) -> crate::Result<Vec<u8>> {
    const DAY_MS: i64 = 24 * 3600 * 1000;
    let time = |ms: i64| {
        let digits: String = rfc3339(ms).chars().filter(|c| c.is_ascii_digit()).collect();
        tlv(UTC_TIME, &[&digits.as_bytes()[2..], b"Z"])
    };
    let cn = tlv(SEQUENCE, &[OID_COMMON_NAME, &tlv(0x0c, &[b"ACME challenge"])]);
    let subject = tlv(SEQUENCE, &[&tlv(SET, &[&cn])]);
    let acme = tlv(
        SEQUENCE,
        &[
            OID_ACME_IDENTIFIER,
            &[0x01, 0x01, 0xff], // critical
            &tlv(OCTET_STRING, &[&tlv(OCTET_STRING, &[digest])]),
        ],
    );
    let extensions = tlv(SEQUENCE, &[&san_extension(&[name.to_string()]), &acme]);
    let tbs = tlv(
        SEQUENCE,
        &[
            &tlv(0xa0, &[&tlv(INTEGER, &[&[2]])]), // v3
            &tlv(INTEGER, &[&[1]]),
            &tlv(SEQUENCE, &[OID_ECDSA_SHA256]),
            &subject,
            &tlv(SEQUENCE, &[&time(now_ms - DAY_MS), &time(now_ms + 7 * DAY_MS)]),
            &subject,
            &public_key_info(key),
            &tlv(0xa3, &[&extensions]),
        ],
    );
    signed(&tbs, key)
}

/// Splits the first element off `data`, returning `(tag, content, rest)`.
fn read(data: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, data) = data.split_first()?;
    let (&first, mut data) = data.split_first()?;
    let mut len = first as usize;
    if first >= 0x80 {
        let n = (first & 0x7f) as usize;
        if n == 0 || n > 4 || data.len() < n {
            return None;
        }
        len = data[..n].iter().fold(0, |a, &b| a << 8 | b as usize);
        data = &data[n..];
    }
    Some((tag, data.get(..len)?, data.get(len..)?))
}

fn read_time(tag: u8, content: &[u8]) -> Option<i64> {
    let s = std::str::from_utf8(content).ok()?.strip_suffix('Z')?;
    if !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let (year, s) = match (tag, s.len()) {
        (UTC_TIME, 12) => {
            let y: i64 = s[..2].parse().ok()?;
            (if y < 50 { 2000 + y } else { 1900 + y }, &s[2..])
        }
        (GENERALIZED_TIME, 14) => (s[..4].parse().ok()?, &s[4..]),
        _ => return None,
    };
    let n = |i: usize| s[i..i + 2].parse::<i64>().ok();
    let (month, day, hour, min, sec) = (n(0)?, n(2)?, n(4)?, n(6)?, n(8)?);
    // Days-from-civil (Howard Hinnant's algorithm), the inverse of the one in `rfc3339`.
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * ((month + 9) % 12) + 2) / 5 + day - 1;
    let days = era * 146_097 + yoe * 365 + yoe / 4 - yoe / 100 + doy - 719_468;
    Some((((days * 24 + hour) * 60 + min) * 60 + sec) * 1000)
}

/// A certificate's `(notBefore, notAfter)`, in milliseconds since the Unix epoch.
pub fn validity(cert: &[u8]) -> Option<(i64, i64)> {
    let (_, cert, _) = read(cert)?;
    let (_, mut tbs, _) = read(cert)?;
    if let (0xa0, _, rest) = read(tbs)? {
        tbs = rest; // Explicit version.
    }
    for _ in 0..3 {
        tbs = read(tbs)?.2; // Serial number, signature algorithm, issuer.
    }
    let (_, validity, _) = read(tbs)?;
    let (tag, from, rest) = read(validity)?;
    let (tag2, to, _) = read(rest)?;
    Some((read_time(tag, from)?, read_time(tag2, to)?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn times() {
        assert_eq!(read_time(UTC_TIME, b"700101000000Z"), Some(0));
        assert_eq!(read_time(GENERALIZED_TIME, b"20240229123456Z"), Some(1_709_210_096_000));
        assert_eq!(read_time(UTC_TIME, b"garbage"), None);
        for ms in [951_782_400_000, 1_798_329_599_000, 1_830_297_600_000] {
            let d: String = rfc3339(ms).chars().filter(|c| c.is_ascii_digit()).collect();
            assert_eq!(read_time(GENERALIZED_TIME, format!("{d}Z").as_bytes()), Some(ms));
        }
    }

    #[test]
    fn long_lengths() {
        for n in [0, 127, 128, 255, 256, 70_000] {
            let body = vec![7u8; n];
            let der = tlv(OCTET_STRING, &[&body]);
            assert_eq!(read(&der), Some((OCTET_STRING, &body[..], &[][..])));
        }
        assert_eq!(read(&[0x30, 0x05, 1]), None);
        assert_eq!(read(&[0x30, 0x84, 0xff, 0xff, 0xff, 0xff, 1]), None);
    }
}
