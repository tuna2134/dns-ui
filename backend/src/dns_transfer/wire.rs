use base64::{engine::general_purpose::STANDARD, Engine as _};
use chrono::Utc;
use hmac::{Hmac, KeyInit, Mac};
use serde::{Deserialize, Serialize};
use sha1::Sha1;
use sha2::{Sha256, Sha384, Sha512};
use std::{
    net::{Ipv4Addr, Ipv6Addr},
    time::{Duration, Instant},
};
use subtle::ConstantTimeEq;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    time::{timeout, timeout_at},
};

use crate::error::{AppError, AppResult};

pub const QTYPE_A: u16 = 1;
pub const QTYPE_NS: u16 = 2;
pub const QTYPE_CNAME: u16 = 5;
pub const QTYPE_SOA: u16 = 6;
pub const QTYPE_PTR: u16 = 12;
pub const QTYPE_HINFO: u16 = 13;
pub const QTYPE_MX: u16 = 15;
pub const QTYPE_TXT: u16 = 16;
pub const QTYPE_AAAA: u16 = 28;
pub const QTYPE_SRV: u16 = 33;
pub const QTYPE_DS: u16 = 43;
pub const QTYPE_SSHFP: u16 = 44;
pub const QTYPE_RRSIG: u16 = 46;
pub const QTYPE_NSEC: u16 = 47;
pub const QTYPE_DNSKEY: u16 = 48;
pub const QTYPE_NSEC3: u16 = 50;
pub const QTYPE_TLSA: u16 = 52;
pub const QTYPE_TSIG: u16 = 250;
pub const QTYPE_IXFR: u16 = 251;
pub const QTYPE_AXFR: u16 = 252;
pub const QTYPE_CAA: u16 = 257;

pub const CLASS_IN: u16 = 1;
pub const CLASS_ANY: u16 = 255;

// Per-transfer bounds. A 1M-record zone is roughly 30-250 MiB on the wire
// (plain vs. DNSSEC-signed), so real zones fit well inside these.
const MAX_TRANSFER_RECORDS: usize = 1_000_000;
const MAX_TRANSFER_BYTES: usize = 256 * 1024 * 1024;
const MAX_TRANSFER_DURATION: Duration = Duration::from_secs(600);

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TsigConfig {
    pub name: String,
    pub algorithm: String,
    pub secret_base64: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TransferRecord {
    pub name: String,
    pub rtype: String,
    pub rtype_code: u16,
    pub class: String,
    pub ttl: u32,
    pub content: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SoaData {
    pub mname: String,
    pub rname: String,
    pub serial: u32,
    pub refresh: u32,
    pub retry: u32,
    pub expire: u32,
    pub minimum: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IxfrSequence {
    pub from_serial: u32,
    pub to_serial: u32,
    pub deleted: Vec<TransferRecord>,
    pub added: Vec<TransferRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AxfrResult {
    pub zone: String,
    pub soa_serial: Option<u32>,
    pub records: Vec<TransferRecord>,
    pub messages_received: usize,
    pub tsig_verified: bool,
    pub duration_ms: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IxfrResult {
    pub zone: String,
    pub client_serial: u32,
    pub server_serial: Option<u32>,
    pub status: String, // "success" | "up_to_date"
    pub fallback_to_axfr: bool,
    pub sequences: Vec<IxfrSequence>,
    pub added: Vec<TransferRecord>,
    pub removed: Vec<TransferRecord>,
    /// Populated when the server falls back to a full AXFR response per RFC 1995
    pub full_records: Vec<TransferRecord>,
    pub messages_received: usize,
    pub tsig_verified: bool,
    pub duration_ms: i64,
}

/// Encodes a domain name into canonical DNS wire format (no compression).
pub fn encode_dns_name(name: &str) -> AppResult<Vec<u8>> {
    let trimmed = name.trim();
    if trimmed.is_empty() || trimmed == "." {
        return Ok(vec![0]);
    }
    let stripped = trimmed.trim_end_matches('.');
    let mut out = Vec::with_capacity(stripped.len() + 2);
    for label in stripped.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(AppError::BadRequest(format!(
                "Invalid DNS label '{}' in '{}'",
                label, name
            )));
        }
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    Ok(out)
}

/// Canonical lowercase wire-format DNS name (RFC 2845 / RFC 4034).
pub fn encode_canonical_name(name: &str) -> AppResult<Vec<u8>> {
    encode_dns_name(&name.to_ascii_lowercase())
}

/// Decodes a DNS name from `packet` starting at `offset`, supporting RFC 1035 compression pointers.
pub fn decode_dns_name(packet: &[u8], offset: usize) -> AppResult<(String, usize)> {
    let mut labels = Vec::new();
    let mut pos = offset;
    let mut jumped = false;
    let mut return_offset = offset;
    let mut jumps = 0u8;

    loop {
        if pos >= packet.len() {
            return Err(AppError::DnsTransfer(
                "Truncated DNS name in wire packet".to_string(),
            ));
        }
        let len = packet[pos];
        if len == 0 {
            if !jumped {
                return_offset = pos + 1;
            }
            break;
        }
        if (len & 0xC0) == 0xC0 {
            if pos + 1 >= packet.len() {
                return Err(AppError::DnsTransfer(
                    "Truncated DNS compression pointer".to_string(),
                ));
            }
            let ptr = (((len & 0x3F) as usize) << 8) | (packet[pos + 1] as usize);
            if !jumped {
                return_offset = pos + 2;
                jumped = true;
            }
            pos = ptr;
            jumps += 1;
            if jumps > 64 {
                return Err(AppError::DnsTransfer(
                    "DNS compression pointer loop detected".to_string(),
                ));
            }
            continue;
        }
        if (len & 0xC0) != 0 {
            return Err(AppError::DnsTransfer(format!(
                "Invalid DNS label length byte 0x{:02x}",
                len
            )));
        }
        let end = pos + 1 + (len as usize);
        if end > packet.len() {
            return Err(AppError::DnsTransfer(
                "DNS label extends past end of packet".to_string(),
            ));
        }
        let label = String::from_utf8_lossy(&packet[pos + 1..end]).into_owned();
        labels.push(label);
        pos = end;
    }

    let fqdn = if labels.is_empty() {
        ".".to_string()
    } else {
        format!("{}.", labels.join("."))
    };
    Ok((fqdn, return_offset))
}

pub fn rtype_name(code: u16) -> String {
    match code {
        QTYPE_A => "A".to_string(),
        QTYPE_NS => "NS".to_string(),
        QTYPE_CNAME => "CNAME".to_string(),
        QTYPE_SOA => "SOA".to_string(),
        QTYPE_PTR => "PTR".to_string(),
        QTYPE_HINFO => "HINFO".to_string(),
        QTYPE_MX => "MX".to_string(),
        QTYPE_TXT => "TXT".to_string(),
        QTYPE_AAAA => "AAAA".to_string(),
        QTYPE_SRV => "SRV".to_string(),
        QTYPE_DS => "DS".to_string(),
        QTYPE_SSHFP => "SSHFP".to_string(),
        QTYPE_RRSIG => "RRSIG".to_string(),
        QTYPE_NSEC => "NSEC".to_string(),
        QTYPE_DNSKEY => "DNSKEY".to_string(),
        QTYPE_NSEC3 => "NSEC3".to_string(),
        QTYPE_TLSA => "TLSA".to_string(),
        QTYPE_TSIG => "TSIG".to_string(),
        QTYPE_IXFR => "IXFR".to_string(),
        QTYPE_AXFR => "AXFR".to_string(),
        QTYPE_CAA => "CAA".to_string(),
        other => format!("TYPE{}", other),
    }
}

fn rcode_description(rcode: u16) -> &'static str {
    match rcode {
        0 => "NOERROR",
        1 => "FORMERR (Format Error)",
        2 => "SERVFAIL (Server Failure)",
        3 => "NXDOMAIN (Non-Existent Domain)",
        4 => "NOTIMP (Not Implemented)",
        5 => "REFUSED (Transfer Refused — check ALLOW-AXFR-FROM / TSIG)",
        9 => "NOTAUTH (Not Authoritative / TSIG Bad Signature)",
        _ => "UNKNOWN_RCODE",
    }
}

fn normalize_tsig_algorithm(alg: &str) -> String {
    let lower = alg.trim().to_ascii_lowercase();
    let base = lower.trim_end_matches('.');
    match base {
        "hmac-sha256" => "hmac-sha256.".to_string(),
        "hmac-sha384" => "hmac-sha384.".to_string(),
        "hmac-sha512" => "hmac-sha512.".to_string(),
        "hmac-sha1" => "hmac-sha1.".to_string(),
        other => format!("{}.", other),
    }
}

fn compute_tsig_mac(alg: &str, key_bytes: &[u8], data: &[u8]) -> AppResult<Vec<u8>> {
    let norm = normalize_tsig_algorithm(alg);
    match norm.as_str() {
        "hmac-sha256." => {
            let mut mac = Hmac::<Sha256>::new_from_slice(key_bytes)
                .map_err(|_| AppError::BadRequest("Invalid TSIG key".to_string()))?;
            mac.update(data);
            Ok(mac.finalize().into_bytes().to_vec())
        }
        "hmac-sha384." => {
            let mut mac = Hmac::<Sha384>::new_from_slice(key_bytes)
                .map_err(|_| AppError::BadRequest("Invalid TSIG key".to_string()))?;
            mac.update(data);
            Ok(mac.finalize().into_bytes().to_vec())
        }
        "hmac-sha512." => {
            let mut mac = Hmac::<Sha512>::new_from_slice(key_bytes)
                .map_err(|_| AppError::BadRequest("Invalid TSIG key".to_string()))?;
            mac.update(data);
            Ok(mac.finalize().into_bytes().to_vec())
        }
        "hmac-sha1." => {
            let mut mac = Hmac::<Sha1>::new_from_slice(key_bytes)
                .map_err(|_| AppError::BadRequest("Invalid TSIG key".to_string()))?;
            mac.update(data);
            Ok(mac.finalize().into_bytes().to_vec())
        }
        other => Err(AppError::BadRequest(format!(
            "Unsupported TSIG algorithm '{}'. Supported: hmac-sha256, hmac-sha384, hmac-sha512, hmac-sha1.",
            other
        ))),
    }
}

/// Appends an RFC 2845 TSIG RR to a DNS message and returns the computed MAC.
pub fn sign_message_tsig(msg: &mut Vec<u8>, tsig: &TsigConfig) -> AppResult<Vec<u8>> {
    if msg.len() < 12 {
        return Err(AppError::DnsTransfer("DNS message too short for TSIG".to_string()));
    }
    let key_bytes = STANDARD
        .decode(tsig.secret_base64.trim())
        .map_err(|_| AppError::BadRequest("TSIG secret must be valid Base64.".to_string()))?;

    let canonical_key = encode_canonical_name(&tsig.name)?;
    let alg_name = normalize_tsig_algorithm(&tsig.algorithm);
    let canonical_alg = encode_canonical_name(&alg_name)?;
    let now_secs = Utc::now().timestamp() as u64;
    let fudge: u16 = 300;
    let orig_id = u16::from_be_bytes([msg[0], msg[1]]);

    // TSIG signing input: raw unsigned message + TSIG variables
    let mut to_sign = Vec::with_capacity(msg.len() + 64);
    to_sign.extend_from_slice(msg);
    to_sign.extend_from_slice(&canonical_key);
    to_sign.extend_from_slice(&CLASS_ANY.to_be_bytes());
    to_sign.extend_from_slice(&0u32.to_be_bytes()); // TTL = 0
    to_sign.extend_from_slice(&canonical_alg);
    // 48-bit time signed
    to_sign.extend_from_slice(&((now_secs >> 32) as u16).to_be_bytes());
    to_sign.extend_from_slice(&(now_secs as u32).to_be_bytes());
    to_sign.extend_from_slice(&fudge.to_be_bytes());
    to_sign.extend_from_slice(&0u16.to_be_bytes()); // error = 0
    to_sign.extend_from_slice(&0u16.to_be_bytes()); // other_len = 0

    let mac = compute_tsig_mac(&alg_name, &key_bytes, &to_sign)?;

    // Build TSIG RDATA
    let mut rdata = Vec::with_capacity(canonical_alg.len() + 16 + mac.len());
    rdata.extend_from_slice(&canonical_alg);
    rdata.extend_from_slice(&((now_secs >> 32) as u16).to_be_bytes());
    rdata.extend_from_slice(&(now_secs as u32).to_be_bytes());
    rdata.extend_from_slice(&fudge.to_be_bytes());
    rdata.extend_from_slice(&(mac.len() as u16).to_be_bytes());
    rdata.extend_from_slice(&mac);
    rdata.extend_from_slice(&orig_id.to_be_bytes());
    rdata.extend_from_slice(&0u16.to_be_bytes()); // error
    rdata.extend_from_slice(&0u16.to_be_bytes()); // other len

    // Increment ARCOUNT in header
    let arcount = u16::from_be_bytes([msg[10], msg[11]]);
    msg[10..12].copy_from_slice(&(arcount + 1).to_be_bytes());

    // Append TSIG RR
    msg.extend_from_slice(&canonical_key);
    msg.extend_from_slice(&QTYPE_TSIG.to_be_bytes());
    msg.extend_from_slice(&CLASS_ANY.to_be_bytes());
    msg.extend_from_slice(&0u32.to_be_bytes());
    msg.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
    msg.extend_from_slice(&rdata);

    Ok(mac)
}

#[derive(Debug)]
struct ParsedTsig {
    key_name: String,
    algorithm: String,
    time_signed: u64,
    fudge: u16,
    mac: Vec<u8>,
    original_id: u16,
    error: u16,
    other_data: Vec<u8>,
    rr_start_offset: usize,
}

#[derive(Debug)]
struct ParsedMessage {
    rcode: u16,
    answers: Vec<(TransferRecord, Option<SoaData>)>,
    tsig: Option<ParsedTsig>,
}

fn decode_rdata(
    packet: &[u8],
    rtype: u16,
    rd_offset: usize,
    rdlength: usize,
) -> AppResult<(String, Option<SoaData>)> {
    let rd_end = rd_offset + rdlength;
    if rd_end > packet.len() {
        return Err(AppError::DnsTransfer(
            "Truncated RDATA in DNS response".to_string(),
        ));
    }
    let slice = &packet[rd_offset..rd_end];

    match rtype {
        QTYPE_A if rdlength == 4 => {
            let ip = Ipv4Addr::new(slice[0], slice[1], slice[2], slice[3]);
            Ok((ip.to_string(), None))
        }
        QTYPE_AAAA if rdlength == 16 => {
            let mut arr = [0u8; 16];
            arr.copy_from_slice(slice);
            let ip = Ipv6Addr::from(arr);
            Ok((ip.to_string(), None))
        }
        QTYPE_NS | QTYPE_CNAME | QTYPE_PTR => {
            let (target, _) = decode_dns_name(packet, rd_offset)?;
            Ok((target, None))
        }
        QTYPE_MX if rdlength >= 3 => {
            let pref = u16::from_be_bytes([slice[0], slice[1]]);
            let (exchange, _) = decode_dns_name(packet, rd_offset + 2)?;
            Ok((format!("{} {}", pref, exchange), None))
        }
        QTYPE_SOA => {
            let (mname, next) = decode_dns_name(packet, rd_offset)?;
            let (rname, next) = decode_dns_name(packet, next)?;
            if next + 20 > rd_end {
                return Err(AppError::DnsTransfer("Truncated SOA record".to_string()));
            }
            let serial = u32::from_be_bytes(packet[next..next + 4].try_into().unwrap());
            let refresh = u32::from_be_bytes(packet[next + 4..next + 8].try_into().unwrap());
            let retry = u32::from_be_bytes(packet[next + 8..next + 12].try_into().unwrap());
            let expire = u32::from_be_bytes(packet[next + 12..next + 16].try_into().unwrap());
            let minimum = u32::from_be_bytes(packet[next + 16..next + 20].try_into().unwrap());
            let soa = SoaData {
                mname: mname.clone(),
                rname: rname.clone(),
                serial,
                refresh,
                retry,
                expire,
                minimum,
            };
            let content = format!(
                "{} {} {} {} {} {} {}",
                mname, rname, serial, refresh, retry, expire, minimum
            );
            Ok((content, Some(soa)))
        }
        QTYPE_TXT => {
            let mut parts = Vec::new();
            let mut pos = 0;
            while pos < slice.len() {
                let slen = slice[pos] as usize;
                pos += 1;
                if pos + slen > slice.len() {
                    break;
                }
                let txt = String::from_utf8_lossy(&slice[pos..pos + slen]);
                let escaped = txt.replace('\\', "\\\\").replace('"', "\\\"");
                parts.push(format!("\"{}\"", escaped));
                pos += slen;
            }
            Ok((parts.join(" "), None))
        }
        QTYPE_SRV if rdlength >= 7 => {
            let priority = u16::from_be_bytes([slice[0], slice[1]]);
            let weight = u16::from_be_bytes([slice[2], slice[3]]);
            let port = u16::from_be_bytes([slice[4], slice[5]]);
            let (target, _) = decode_dns_name(packet, rd_offset + 6)?;
            Ok((format!("{} {} {} {}", priority, weight, port, target), None))
        }
        QTYPE_CAA if rdlength >= 2 => {
            let flags = slice[0];
            let tag_len = slice[1] as usize;
            if 2 + tag_len <= slice.len() {
                let tag = String::from_utf8_lossy(&slice[2..2 + tag_len]);
                let val = String::from_utf8_lossy(&slice[2 + tag_len..]);
                Ok((format!("{} {} \"{}\"", flags, tag, val), None))
            } else {
                Ok((format_rfc3597(slice), None))
            }
        }
        QTYPE_DS if rdlength >= 4 => {
            let key_tag = u16::from_be_bytes([slice[0], slice[1]]);
            let alg = slice[2];
            let digest_type = slice[3];
            let digest = hex_upper(&slice[4..]);
            Ok((format!("{} {} {} {}", key_tag, alg, digest_type, digest), None))
        }
        QTYPE_DNSKEY if rdlength >= 4 => {
            let flags = u16::from_be_bytes([slice[0], slice[1]]);
            let proto = slice[2];
            let alg = slice[3];
            let pubkey = STANDARD.encode(&slice[4..]);
            Ok((format!("{} {} {} {}", flags, proto, alg, pubkey), None))
        }
        QTYPE_TLSA if rdlength >= 3 => {
            let usage = slice[0];
            let selector = slice[1];
            let matching = slice[2];
            let cert_data = hex_upper(&slice[3..]);
            Ok((
                format!("{} {} {} {}", usage, selector, matching, cert_data),
                None,
            ))
        }
        QTYPE_SSHFP if rdlength >= 2 => {
            let alg = slice[0];
            let fp_type = slice[1];
            let fp = hex_upper(&slice[2..]);
            Ok((format!("{} {} {}", alg, fp_type, fp), None))
        }
        _ => Ok((format_rfc3597(slice), None)),
    }
}

fn hex_upper(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut s, "{:02X}", b);
    }
    s
}

fn format_rfc3597(bytes: &[u8]) -> String {
    format!("\\# {} {}", bytes.len(), hex_upper(bytes))
}

fn parse_tsig_rdata(
    packet: &[u8],
    key_name: String,
    rd_offset: usize,
    rdlength: usize,
    rr_start_offset: usize,
) -> AppResult<ParsedTsig> {
    let rd_end = rd_offset + rdlength;
    if rd_end > packet.len() {
        return Err(AppError::DnsTransfer("Truncated TSIG RDATA".to_string()));
    }
    let (algorithm, mut pos) = decode_dns_name(packet, rd_offset)?;
    if pos + 10 > rd_end {
        return Err(AppError::DnsTransfer("Truncated TSIG timestamps".to_string()));
    }
    let time_hi = u16::from_be_bytes([packet[pos], packet[pos + 1]]) as u64;
    let time_lo = u32::from_be_bytes(packet[pos + 2..pos + 6].try_into().unwrap()) as u64;
    let time_signed = (time_hi << 32) | time_lo;
    let fudge = u16::from_be_bytes([packet[pos + 6], packet[pos + 7]]);
    let mac_len = u16::from_be_bytes([packet[pos + 8], packet[pos + 9]]) as usize;
    pos += 10;

    if pos + mac_len + 6 > rd_end {
        return Err(AppError::DnsTransfer("Truncated TSIG MAC".to_string()));
    }
    let mac = packet[pos..pos + mac_len].to_vec();
    pos += mac_len;

    let original_id = u16::from_be_bytes([packet[pos], packet[pos + 1]]);
    let error = u16::from_be_bytes([packet[pos + 2], packet[pos + 3]]);
    let other_len = u16::from_be_bytes([packet[pos + 4], packet[pos + 5]]) as usize;
    pos += 6;
    if pos + other_len > rd_end {
        return Err(AppError::DnsTransfer("Truncated TSIG other data".to_string()));
    }
    let other_data = packet[pos..pos + other_len].to_vec();

    Ok(ParsedTsig {
        key_name,
        algorithm,
        time_signed,
        fudge,
        mac,
        original_id,
        error,
        other_data,
        rr_start_offset,
    })
}

fn parse_message(packet: &[u8]) -> AppResult<ParsedMessage> {
    if packet.len() < 12 {
        return Err(AppError::DnsTransfer(
            "DNS TCP message shorter than 12-byte header".to_string(),
        ));
    }
    let flags = u16::from_be_bytes([packet[2], packet[3]]);
    let rcode = flags & 0x000F;
    let qdcount = u16::from_be_bytes([packet[4], packet[5]]);
    let ancount = u16::from_be_bytes([packet[6], packet[7]]);
    let nscount = u16::from_be_bytes([packet[8], packet[9]]);
    let arcount = u16::from_be_bytes([packet[10], packet[11]]);

    let mut pos = 12;

    // Skip Question section
    for _ in 0..qdcount {
        let (_, next) = decode_dns_name(packet, pos)?;
        if next + 4 > packet.len() {
            return Err(AppError::DnsTransfer("Truncated DNS question".to_string()));
        }
        pos = next + 4;
    }

    // Parse Answer section
    let mut answers = Vec::with_capacity(ancount as usize);
    for _ in 0..ancount {
        let (name, next) = decode_dns_name(packet, pos)?;
        if next + 10 > packet.len() {
            return Err(AppError::DnsTransfer("Truncated Answer RR header".to_string()));
        }
        let rtype = u16::from_be_bytes([packet[next], packet[next + 1]]);
        let class = u16::from_be_bytes([packet[next + 2], packet[next + 3]]);
        let ttl = u32::from_be_bytes(packet[next + 4..next + 8].try_into().unwrap());
        let rdlength = u16::from_be_bytes([packet[next + 8], packet[next + 9]]) as usize;
        let rd_offset = next + 10;
        let (content, soa) = decode_rdata(packet, rtype, rd_offset, rdlength)?;
        pos = rd_offset + rdlength;

        answers.push((
            TransferRecord {
                name,
                rtype: rtype_name(rtype),
                rtype_code: rtype,
                class: if class == CLASS_IN {
                    "IN".to_string()
                } else {
                    format!("CLASS{}", class)
                },
                ttl,
                content,
            },
            soa,
        ));
    }

    // Skip Authority section
    for _ in 0..nscount {
        let (_, next) = decode_dns_name(packet, pos)?;
        if next + 10 > packet.len() {
            return Err(AppError::DnsTransfer("Truncated Authority RR".to_string()));
        }
        let rdlength = u16::from_be_bytes([packet[next + 8], packet[next + 9]]) as usize;
        pos = next + 10 + rdlength;
    }

    // Parse Additional section looking for TSIG RR
    let mut tsig = None;
    for _ in 0..arcount {
        let rr_start = pos;
        let (name, next) = decode_dns_name(packet, pos)?;
        if next + 10 > packet.len() {
            return Err(AppError::DnsTransfer("Truncated Additional RR".to_string()));
        }
        let rtype = u16::from_be_bytes([packet[next], packet[next + 1]]);
        let rdlength = u16::from_be_bytes([packet[next + 8], packet[next + 9]]) as usize;
        let rd_offset = next + 10;
        if rtype == QTYPE_TSIG {
            tsig = Some(parse_tsig_rdata(packet, name, rd_offset, rdlength, rr_start)?);
        }
        pos = rd_offset + rdlength;
    }

    Ok(ParsedMessage {
        rcode,
        answers,
        tsig,
    })
}

fn verify_tsig_response(
    raw_packet: &[u8],
    parsed_tsig: &ParsedTsig,
    tsig_cfg: &TsigConfig,
    prior_mac: &[u8],
    unsigned_since_prior: &[u8],
    is_first_response: bool,
) -> AppResult<Vec<u8>> {
    if parsed_tsig.error != 0 {
        return Err(AppError::DnsTransfer(format!(
            "TSIG error returned by server (code {})",
            parsed_tsig.error
        )));
    }
    let key_bytes = STANDARD
        .decode(tsig_cfg.secret_base64.trim())
        .map_err(|_| AppError::BadRequest("Invalid TSIG base64 secret".to_string()))?;

    // Check clock skew within fudge
    let now = Utc::now().timestamp() as u64;
    let diff = now.abs_diff(parsed_tsig.time_signed);
    if diff > parsed_tsig.fudge as u64 {
        return Err(AppError::DnsTransfer(
            "TSIG BADTIME: server clock skew exceeds fudge window".to_string(),
        ));
    }

    // Reconstruct unsigned packet (strip TSIG RR and decrement ARCOUNT, restore original_id)
    let mut unsigned = raw_packet[..parsed_tsig.rr_start_offset].to_vec();
    unsigned[0..2].copy_from_slice(&parsed_tsig.original_id.to_be_bytes());
    let arcount = u16::from_be_bytes([unsigned[10], unsigned[11]]);
    if arcount > 0 {
        unsigned[10..12].copy_from_slice(&(arcount - 1).to_be_bytes());
    }

    let mut to_sign = Vec::with_capacity(prior_mac.len() + unsigned.len() + 64);
    to_sign.extend_from_slice(&(prior_mac.len() as u16).to_be_bytes());
    to_sign.extend_from_slice(prior_mac);
    to_sign.extend_from_slice(unsigned_since_prior);
    to_sign.extend_from_slice(&unsigned);

    if is_first_response {
        let canonical_key = encode_canonical_name(&parsed_tsig.key_name)?;
        let canonical_alg = encode_canonical_name(&parsed_tsig.algorithm)?;
        to_sign.extend_from_slice(&canonical_key);
        to_sign.extend_from_slice(&CLASS_ANY.to_be_bytes());
        to_sign.extend_from_slice(&0u32.to_be_bytes());
        to_sign.extend_from_slice(&canonical_alg);
        to_sign.extend_from_slice(&((parsed_tsig.time_signed >> 32) as u16).to_be_bytes());
        to_sign.extend_from_slice(&(parsed_tsig.time_signed as u32).to_be_bytes());
        to_sign.extend_from_slice(&parsed_tsig.fudge.to_be_bytes());
        to_sign.extend_from_slice(&parsed_tsig.error.to_be_bytes());
        to_sign.extend_from_slice(&(parsed_tsig.other_data.len() as u16).to_be_bytes());
        to_sign.extend_from_slice(&parsed_tsig.other_data);
    } else {
        // Subsequent TCP TSIG messages chain only time_signed + fudge (RFC 8945 Section 5.3.1)
        to_sign.extend_from_slice(&((parsed_tsig.time_signed >> 32) as u16).to_be_bytes());
        to_sign.extend_from_slice(&(parsed_tsig.time_signed as u32).to_be_bytes());
        to_sign.extend_from_slice(&parsed_tsig.fudge.to_be_bytes());
    }

    let expected = compute_tsig_mac(&parsed_tsig.algorithm, &key_bytes, &to_sign)?;
    let ok = expected.len() == parsed_tsig.mac.len()
        && bool::from(expected.as_slice().ct_eq(parsed_tsig.mac.as_slice()));
    if !ok {
        return Err(AppError::DnsTransfer(
            "TSIG signature verification failed (BADSIG)".to_string(),
        ));
    }

    Ok(parsed_tsig.mac.clone())
}

/// Verifies the TSIG chain of a multi-message TCP response (RFC 8945 Section 5.3.1):
/// the first and last messages must be signed, at most 99 in a row may be unsigned,
/// and each MAC covers the unsigned messages sent since the previous one.
struct TsigStream<'a> {
    cfg: &'a TsigConfig,
    prior_mac: Vec<u8>,
    unsigned: Vec<u8>,
    unsigned_count: usize,
    first: bool,
}

impl<'a> TsigStream<'a> {
    fn new(cfg: &'a TsigConfig, request_mac: Vec<u8>) -> Self {
        Self {
            cfg,
            prior_mac: request_mac,
            unsigned: Vec::new(),
            unsigned_count: 0,
            first: true,
        }
    }

    fn verify(&mut self, raw: &[u8], tsig: Option<&ParsedTsig>) -> AppResult<()> {
        match tsig {
            Some(t) => {
                self.prior_mac = verify_tsig_response(
                    raw,
                    t,
                    self.cfg,
                    &self.prior_mac,
                    &self.unsigned,
                    self.first,
                )?;
                self.unsigned.clear();
                self.unsigned_count = 0;
            }
            None if self.first => {
                return Err(AppError::DnsTransfer(
                    "TSIG was requested but server response was unsigned".to_string(),
                ))
            }
            None => {
                self.unsigned_count += 1;
                if self.unsigned_count > 99 {
                    return Err(AppError::DnsTransfer(
                        "TSIG: server sent more than 99 consecutive unsigned messages".to_string(),
                    ));
                }
                self.unsigned.extend_from_slice(raw);
            }
        }
        self.first = false;
        Ok(())
    }

    fn finish(&self) -> AppResult<()> {
        if self.unsigned_count > 0 {
            return Err(AppError::DnsTransfer(
                "TSIG was requested but the final message of the transfer was unsigned".to_string(),
            ));
        }
        Ok(())
    }
}

fn build_axfr_query(zone: &str) -> AppResult<Vec<u8>> {
    let txid: u16 = rand::random();
    let mut msg = Vec::with_capacity(64);
    msg.extend_from_slice(&txid.to_be_bytes());
    msg.extend_from_slice(&0x0000u16.to_be_bytes()); // standard query
    msg.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT = 1
    msg.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT = 0
    msg.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT = 0
    msg.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT = 0
    msg.extend_from_slice(&encode_dns_name(zone)?);
    msg.extend_from_slice(&QTYPE_AXFR.to_be_bytes());
    msg.extend_from_slice(&CLASS_IN.to_be_bytes());
    Ok(msg)
}

/// Builds an RFC 1995 IXFR query with the client's current SOA serial in the Authority section (NSCOUNT=1).
fn build_ixfr_query(zone: &str, client_serial: u32) -> AppResult<Vec<u8>> {
    let txid: u16 = rand::random();
    let qname = encode_dns_name(zone)?;
    let mut msg = Vec::with_capacity(96);
    msg.extend_from_slice(&txid.to_be_bytes());
    msg.extend_from_slice(&0x0000u16.to_be_bytes());
    msg.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT = 1
    msg.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT = 0
    msg.extend_from_slice(&1u16.to_be_bytes()); // NSCOUNT = 1 (client SOA per RFC 1995)
    msg.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT = 0

    // Question section: <zone> IN IXFR
    msg.extend_from_slice(&qname);
    msg.extend_from_slice(&QTYPE_IXFR.to_be_bytes());
    msg.extend_from_slice(&CLASS_IN.to_be_bytes());

    // Authority section: <zone> 0 IN SOA . . <client_serial> 0 0 0 0
    let mut soa_rdata = Vec::with_capacity(22);
    soa_rdata.push(0); // mname "."
    soa_rdata.push(0); // rname "."
    soa_rdata.extend_from_slice(&client_serial.to_be_bytes());
    soa_rdata.extend_from_slice(&0u32.to_be_bytes()); // refresh
    soa_rdata.extend_from_slice(&0u32.to_be_bytes()); // retry
    soa_rdata.extend_from_slice(&0u32.to_be_bytes()); // expire
    soa_rdata.extend_from_slice(&0u32.to_be_bytes()); // minimum

    msg.extend_from_slice(&qname);
    msg.extend_from_slice(&QTYPE_SOA.to_be_bytes());
    msg.extend_from_slice(&CLASS_IN.to_be_bytes());
    msg.extend_from_slice(&0u32.to_be_bytes()); // TTL
    msg.extend_from_slice(&(soa_rdata.len() as u16).to_be_bytes());
    msg.extend_from_slice(&soa_rdata);

    Ok(msg)
}

async fn send_tcp_dns_message(stream: &mut TcpStream, msg: &[u8]) -> AppResult<()> {
    let len = u16::try_from(msg.len())
        .map_err(|_| AppError::DnsTransfer("DNS message exceeds 65535 bytes".to_string()))?;
    stream
        .write_all(&len.to_be_bytes())
        .await
        .map_err(|e| AppError::DnsTransfer(format!("TCP write failed: {}", e)))?;
    stream
        .write_all(msg)
        .await
        .map_err(|e| AppError::DnsTransfer(format!("TCP write failed: {}", e)))?;
    stream
        .flush()
        .await
        .map_err(|e| AppError::DnsTransfer(format!("TCP flush failed: {}", e)))?;
    Ok(())
}

fn read_deadline(transfer_deadline: Instant) -> tokio::time::Instant {
    tokio::time::Instant::from_std(transfer_deadline.min(Instant::now() + Duration::from_secs(10)))
}

fn read_timeout_error(transfer_deadline: Instant, msg: &str) -> AppError {
    if Instant::now() >= transfer_deadline {
        AppError::DnsTransfer(format!(
            "DNS transfer exceeded the {}-second time limit",
            MAX_TRANSFER_DURATION.as_secs()
        ))
    } else {
        AppError::DnsTransfer(msg.to_string())
    }
}

fn check_record_limit(count: usize) -> AppResult<()> {
    if count > MAX_TRANSFER_RECORDS {
        return Err(AppError::DnsTransfer(format!(
            "DNS transfer exceeded the record limit ({} records)",
            MAX_TRANSFER_RECORDS
        )));
    }
    Ok(())
}

async fn read_tcp_dns_message(
    stream: &mut TcpStream,
    transfer_deadline: Instant,
    bytes_read: &mut usize,
) -> AppResult<Option<Vec<u8>>> {
    let mut len_buf = [0u8; 2];
    match timeout_at(
        read_deadline(transfer_deadline),
        stream.read_exact(&mut len_buf),
    )
    .await
    {
        Ok(Ok(_)) => {}
        Ok(Err(e)) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Ok(Err(e)) => {
            return Err(AppError::DnsTransfer(format!(
                "TCP read length failed: {}",
                e
            )))
        }
        Err(_) => {
            return Err(read_timeout_error(
                transfer_deadline,
                "Timed out waiting for DNS transfer response",
            ))
        }
    }
    let msg_len = u16::from_be_bytes(len_buf) as usize;
    if msg_len == 0 {
        return Ok(None);
    }
    *bytes_read += 2 + msg_len;
    if *bytes_read > MAX_TRANSFER_BYTES {
        return Err(AppError::DnsTransfer(format!(
            "DNS transfer exceeded the size limit ({} MiB)",
            MAX_TRANSFER_BYTES / (1024 * 1024)
        )));
    }
    let mut buf = vec![0u8; msg_len];
    timeout_at(
        read_deadline(transfer_deadline),
        stream.read_exact(&mut buf),
    )
    .await
    .map_err(|_| read_timeout_error(transfer_deadline, "Timed out reading DNS message body"))?
    .map_err(|e| AppError::DnsTransfer(format!("TCP read body failed: {}", e)))?;
    Ok(Some(buf))
}

/// Executes a full RFC 5936 AXFR over TCP (with optional RFC 2845 TSIG authentication).
pub async fn execute_axfr(
    host: &str,
    port: u16,
    zone: &str,
    tsig: Option<&TsigConfig>,
) -> AppResult<AxfrResult> {
    let start = Instant::now();
    let canonical_zone = if zone.ends_with('.') {
        zone.to_string()
    } else {
        format!("{}.", zone)
    };

    let mut query = build_axfr_query(&canonical_zone)?;
    let mut tsig_stream = match tsig {
        Some(cfg) => Some(TsigStream::new(cfg, sign_message_tsig(&mut query, cfg)?)),
        None => None,
    };

    let addr = format!("{}:{}", host.trim(), port);
    let mut stream = timeout(Duration::from_secs(10), TcpStream::connect(&addr))
        .await
        .map_err(|_| AppError::DnsTransfer(format!("Connection timed out to {}", addr)))?
        .map_err(|e| AppError::DnsTransfer(format!("Failed to connect to {}: {}", addr, e)))?;

    send_tcp_dns_message(&mut stream, &query).await?;

    let mut records = Vec::new();
    let mut opening_soa_serial: Option<u32> = None;
    let mut messages_received = 0usize;

    let deadline = start + MAX_TRANSFER_DURATION;
    let mut bytes_read = 0usize;
    while let Some(raw) = read_tcp_dns_message(&mut stream, deadline, &mut bytes_read).await? {
        messages_received += 1;
        let parsed = parse_message(&raw)?;

        if parsed.rcode != 0 {
            return Err(AppError::DnsTransfer(format!(
                "AXFR failed for {}: RCODE={} ({})",
                canonical_zone,
                parsed.rcode,
                rcode_description(parsed.rcode)
            )));
        }

        if let Some(ts) = tsig_stream.as_mut() {
            ts.verify(&raw, parsed.tsig.as_ref())?;
        }

        let mut finished = false;
        for (rec, soa_opt) in parsed.answers {
            if let Some(soa) = soa_opt {
                if let Some(first_serial) = opening_soa_serial {
                    if soa.serial == first_serial {
                        // Closing SOA terminates AXFR stream (RFC 5936)
                        finished = true;
                        break;
                    }
                } else {
                    opening_soa_serial = Some(soa.serial);
                }
            }
            records.push(rec);
        }
        check_record_limit(records.len())?;

        if finished {
            break;
        }
    }
    if let Some(ts) = &tsig_stream {
        ts.finish()?;
    }
    let tsig_verified = tsig_stream.is_some();

    if opening_soa_serial.is_none() {
        return Err(AppError::DnsTransfer(
            "AXFR response did not contain an opening SOA record".to_string(),
        ));
    }

    Ok(AxfrResult {
        zone: canonical_zone,
        soa_serial: opening_soa_serial,
        records,
        messages_received,
        tsig_verified,
        duration_ms: start.elapsed().as_millis() as i64,
    })
}

/// Executes an RFC 1995 IXFR over TCP (with optional RFC 2845 TSIG authentication).
/// Automatically handles all 3 RFC 1995 response forms:
/// 1. Up-to-date (single SOA)
/// 2. Incremental diff sequences (deleted + added per serial transition)
/// 3. Fallback to full AXFR transfer
pub async fn execute_ixfr(
    host: &str,
    port: u16,
    zone: &str,
    client_serial: u32,
    tsig: Option<&TsigConfig>,
) -> AppResult<IxfrResult> {
    let start = Instant::now();
    let canonical_zone = if zone.ends_with('.') {
        zone.to_string()
    } else {
        format!("{}.", zone)
    };

    let mut query = build_ixfr_query(&canonical_zone, client_serial)?;
    let mut tsig_stream = match tsig {
        Some(cfg) => Some(TsigStream::new(cfg, sign_message_tsig(&mut query, cfg)?)),
        None => None,
    };

    let addr = format!("{}:{}", host.trim(), port);
    let mut stream = timeout(Duration::from_secs(10), TcpStream::connect(&addr))
        .await
        .map_err(|_| AppError::DnsTransfer(format!("Connection timed out to {}", addr)))?
        .map_err(|e| AppError::DnsTransfer(format!("Failed to connect to {}: {}", addr, e)))?;

    send_tcp_dns_message(&mut stream, &query).await?;

    let mut raw_answers: Vec<(TransferRecord, Option<SoaData>)> = Vec::new();
    let mut messages_received = 0usize;
    let mut server_serial: Option<u32> = None;
    let mut is_incremental_hint: Option<bool> = None;
    let mut soa_seen_count = 0usize;

    let deadline = start + MAX_TRANSFER_DURATION;
    let mut bytes_read = 0usize;
    while let Some(raw) = read_tcp_dns_message(&mut stream, deadline, &mut bytes_read).await? {
        messages_received += 1;
        let parsed = parse_message(&raw)?;

        if parsed.rcode != 0 {
            return Err(AppError::DnsTransfer(format!(
                "IXFR failed for {}: RCODE={} ({})",
                canonical_zone,
                parsed.rcode,
                rcode_description(parsed.rcode)
            )));
        }

        if let Some(ts) = tsig_stream.as_mut() {
            ts.verify(&raw, parsed.tsig.as_ref())?;
        }

        let mut finished = false;
        for (rec, soa_opt) in parsed.answers {
            let is_soa = soa_opt.is_some();
            if let Some(ref soa) = soa_opt {
                if server_serial.is_none() {
                    server_serial = Some(soa.serial);
                }
                soa_seen_count += 1;
            }

            raw_answers.push((rec, soa_opt));

            // Determine transfer mode on the second record:
            // - If 2nd record is SOA with serial != server_serial => incremental IXFR diff
            // - Otherwise => full AXFR fallback (ends when 2nd SOA == server_serial arrives)
            if raw_answers.len() == 2 {
                if let Some(ref second_soa) = raw_answers[1].1 {
                    if Some(second_soa.serial) != server_serial {
                        is_incremental_hint = Some(true);
                    } else {
                        // Two identical SOAs in a row => empty zone AXFR fallback
                        is_incremental_hint = Some(false);
                        finished = true;
                        break;
                    }
                } else {
                    is_incremental_hint = Some(false);
                }
            } else if raw_answers.len() > 2 && is_soa {
                let cur_serial = raw_answers.last().and_then(|(_, s)| s.as_ref()).map(|s| s.serial);
                if cur_serial == server_serial {
                    match is_incremental_hint {
                        Some(false) => {
                            // AXFR fallback ends on closing server_SOA
                            finished = true;
                            break;
                        }
                        Some(true) => {
                            // Incremental IXFR ends on final closing server_SOA (even total SOA count >= 4)
                            if soa_seen_count >= 4 && soa_seen_count % 2 == 0 {
                                finished = true;
                                break;
                            }
                        }
                        None => {}
                    }
                }
            }
        }

        check_record_limit(raw_answers.len())?;

        // Single-message single-SOA response means zone is already up to date (RFC 1995 Section 2)
        if raw_answers.len() == 1 && server_serial.map_or(false, |s| s <= client_serial) {
            break;
        }

        if finished {
            break;
        }
    }
    if let Some(ts) = &tsig_stream {
        ts.finish()?;
    }
    let tsig_verified = tsig_stream.is_some();

    let Some(srv_serial) = server_serial else {
        return Err(AppError::DnsTransfer(
            "IXFR response did not contain an SOA record".to_string(),
        ));
    };

    // Case 1: Up to date (single SOA returned with serial <= client_serial)
    if raw_answers.len() == 1 && srv_serial <= client_serial {
        return Ok(IxfrResult {
            zone: canonical_zone,
            client_serial,
            server_serial: Some(srv_serial),
            status: "up_to_date".to_string(),
            fallback_to_axfr: false,
            sequences: vec![],
            added: vec![],
            removed: vec![],
            full_records: vec![],
            messages_received,
            tsig_verified,
            duration_ms: start.elapsed().as_millis() as i64,
        });
    }

    // Case 2: Incremental IXFR diff sequences
    if is_incremental_hint == Some(true) {
        // Strip leading server_SOA and trailing server_SOA
        let inner = if raw_answers.len() >= 2
            && raw_answers.last().and_then(|(_, s)| s.as_ref()).map(|s| s.serial) == Some(srv_serial)
        {
            &raw_answers[1..raw_answers.len() - 1]
        } else {
            &raw_answers[1..]
        };

        let mut sequences = Vec::new();
        let mut all_added = Vec::new();
        let mut all_removed = Vec::new();

        let mut i = 0;
        while i < inner.len() {
            // Each sequence begins with old_SOA (deleted section), followed by new_SOA (added section)
            let from_serial = match &inner[i].1 {
                Some(soa) => soa.serial,
                None => {
                    i += 1;
                    continue;
                }
            };
            i += 1;

            let mut deleted = Vec::new();
            while i < inner.len() && inner[i].1.is_none() {
                deleted.push(inner[i].0.clone());
                i += 1;
            }

            let to_serial = if i < inner.len() {
                if let Some(ref soa) = inner[i].1 {
                    let s = soa.serial;
                    i += 1;
                    s
                } else {
                    srv_serial
                }
            } else {
                srv_serial
            };

            let mut added = Vec::new();
            while i < inner.len() && inner[i].1.is_none() {
                added.push(inner[i].0.clone());
                i += 1;
            }

            all_removed.extend(deleted.clone());
            all_added.extend(added.clone());
            sequences.push(IxfrSequence {
                from_serial,
                to_serial,
                deleted,
                added,
            });
        }

        return Ok(IxfrResult {
            zone: canonical_zone,
            client_serial,
            server_serial: Some(srv_serial),
            status: "success".to_string(),
            fallback_to_axfr: false,
            sequences,
            added: all_added,
            removed: all_removed,
            full_records: vec![],
            messages_received,
            tsig_verified,
            duration_ms: start.elapsed().as_millis() as i64,
        });
    }

    // Case 3: Fallback to full AXFR (RFC 1995)
    let mut full_records: Vec<TransferRecord> = raw_answers.into_iter().map(|(r, _)| r).collect();
    if full_records.len() >= 2 && full_records.last().map(|r| r.rtype_code) == Some(QTYPE_SOA) {
        full_records.pop();
    }

    Ok(IxfrResult {
        zone: canonical_zone,
        client_serial,
        server_serial: Some(srv_serial),
        status: "success".to_string(),
        fallback_to_axfr: true,
        sequences: vec![],
        added: vec![],
        removed: vec![],
        full_records,
        messages_received,
        tsig_verified,
        duration_ms: start.elapsed().as_millis() as i64,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_dns_name_encode_decode() {
        let wire = encode_dns_name("www.example.com.").unwrap();
        let (decoded, next) = decode_dns_name(&wire, 0).unwrap();
        assert_eq!(decoded, "www.example.com.");
        assert_eq!(next, wire.len());
    }

    #[test]
    fn test_ixfr_query_structure() {
        let q = build_ixfr_query("example.com.", 2026121701).unwrap();
        // QDCOUNT=1, NSCOUNT=1
        assert_eq!(u16::from_be_bytes([q[4], q[5]]), 1);
        assert_eq!(u16::from_be_bytes([q[8], q[9]]), 1);
    }

    #[test]
    fn test_tsig_sign() {
        let mut q = build_axfr_query("example.com.").unwrap();
        let tsig = TsigConfig {
            name: "transfer-key.".to_string(),
            algorithm: "hmac-sha256".to_string(),
            secret_base64: STANDARD.encode(b"super-secret-tsig-key-32-bytes!!"),
        };
        let mac = sign_message_tsig(&mut q, &tsig).unwrap();
        assert_eq!(mac.len(), 32);
        // ARCOUNT should be 1
        assert_eq!(u16::from_be_bytes([q[10], q[11]]), 1);
    }

    fn soa_rr(serial: u32) -> Vec<u8> {
        let mut rd = vec![0, 0]; // mname ".", rname "."
        for v in [serial, 0, 0, 0, 0] {
            rd.extend_from_slice(&v.to_be_bytes());
        }
        let mut rr = encode_dns_name("test.example.").unwrap();
        rr.extend_from_slice(&QTYPE_SOA.to_be_bytes());
        rr.extend_from_slice(&CLASS_IN.to_be_bytes());
        rr.extend_from_slice(&0u32.to_be_bytes());
        rr.extend_from_slice(&(rd.len() as u16).to_be_bytes());
        rr.extend_from_slice(&rd);
        rr
    }

    fn a_rr() -> Vec<u8> {
        let mut rr = vec![0]; // owner "."
        rr.extend_from_slice(&QTYPE_A.to_be_bytes());
        rr.extend_from_slice(&CLASS_IN.to_be_bytes());
        rr.extend_from_slice(&0u32.to_be_bytes());
        rr.extend_from_slice(&4u16.to_be_bytes());
        rr.extend_from_slice(&[192, 0, 2, 1]);
        rr
    }

    /// A response with no question section, `answers` in the answer section and
    /// `additional` (pre-encoded RRs, counted as `arcount`) after it.
    fn response(answers: &[Vec<u8>], additional: &[u8], arcount: u16) -> Vec<u8> {
        let mut msg = vec![0, 0, 0x84, 0x00, 0, 0];
        msg.extend_from_slice(&(answers.len() as u16).to_be_bytes());
        msg.extend_from_slice(&0u16.to_be_bytes());
        msg.extend_from_slice(&arcount.to_be_bytes());
        for rr in answers {
            msg.extend_from_slice(rr);
        }
        msg.extend_from_slice(additional);
        msg
    }

    /// Plays a DNS server on localhost: reads the query, then writes each message
    /// `next` yields until it returns None or the client hangs up.
    async fn serve<F>(mut next: F) -> u16
    where
        F: FnMut(&[u8]) -> Option<Vec<u8>> + Send + 'static,
    {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut len = [0u8; 2];
            stream.read_exact(&mut len).await.unwrap();
            let mut query = vec![0u8; u16::from_be_bytes(len) as usize];
            stream.read_exact(&mut query).await.unwrap();
            while let Some(msg) = next(&query) {
                let mut framed = (msg.len() as u16).to_be_bytes().to_vec();
                framed.extend_from_slice(&msg);
                if stream.write_all(&framed).await.is_err() {
                    return;
                }
            }
        });
        port
    }

    #[tokio::test]
    async fn endless_transfer_stream_hits_byte_cap() {
        // Opening SOA, then an endless run of ~64 KiB messages that carry no records.
        let mut padding = vec![0]; // owner "."
        padding.extend_from_slice(&65280u16.to_be_bytes()); // private-use type
        padding.extend_from_slice(&CLASS_IN.to_be_bytes());
        padding.extend_from_slice(&0u32.to_be_bytes());
        padding.extend_from_slice(&65000u16.to_be_bytes());
        padding.extend_from_slice(&[0u8; 65000]);
        let mut sent_soa = false;
        let port = serve(move |_| {
            if !sent_soa {
                sent_soa = true;
                return Some(response(&[soa_rr(1)], &[], 0));
            }
            Some(response(&[], &padding, 1))
        })
        .await;

        let err = execute_axfr("127.0.0.1", port, "test.example.", None)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("size limit"), "{err}");
    }

    #[tokio::test]
    async fn oversized_transfer_hits_record_cap() {
        let per_message = 4000;
        let messages = MAX_TRANSFER_RECORDS / per_message + 2;
        let batch: Vec<Vec<u8>> = (0..per_message).map(|_| a_rr()).collect();
        for ixfr in [false, true] {
            let batch = batch.clone();
            let mut sent = 0;
            let port = serve(move |_| {
                sent += 1;
                match sent {
                    1 => Some(response(&[soa_rr(2)], &[], 0)),
                    n if n <= messages => Some(response(&batch, &[], 0)),
                    _ => None,
                }
            })
            .await;
            let err = if ixfr {
                execute_ixfr("127.0.0.1", port, "test.example.", 1, None)
                    .await
                    .map(|_| ())
                    .unwrap_err()
            } else {
                execute_axfr("127.0.0.1", port, "test.example.", None)
                    .await
                    .map(|_| ())
                    .unwrap_err()
            };
            assert!(err.to_string().contains("record limit"), "{err}");
        }
    }

    const TEST_KEY: &[u8] = b"super-secret-tsig-key-32-bytes!!";

    fn test_tsig() -> TsigConfig {
        TsigConfig {
            name: "transfer-key.".to_string(),
            algorithm: "hmac-sha256".to_string(),
            secret_base64: STANDARD.encode(TEST_KEY),
        }
    }

    /// Appends a server TSIG RR to `msg`, covering `prior` MAC and the `unsigned`
    /// messages sent since it (RFC 8945 Section 5.3.1). Returns the new MAC.
    fn sign_response(msg: &mut Vec<u8>, prior: &[u8], unsigned: &[u8], first: bool) -> Vec<u8> {
        let key = encode_canonical_name("transfer-key.").unwrap();
        let alg = encode_canonical_name("hmac-sha256.").unwrap();
        let now = Utc::now().timestamp() as u64;
        let mut timers = ((now >> 32) as u16).to_be_bytes().to_vec();
        timers.extend_from_slice(&(now as u32).to_be_bytes());
        timers.extend_from_slice(&300u16.to_be_bytes());

        let mut data = (prior.len() as u16).to_be_bytes().to_vec();
        data.extend_from_slice(prior);
        data.extend_from_slice(unsigned);
        data.extend_from_slice(msg);
        if first {
            data.extend_from_slice(&key);
            data.extend_from_slice(&CLASS_ANY.to_be_bytes());
            data.extend_from_slice(&0u32.to_be_bytes());
            data.extend_from_slice(&alg);
            data.extend_from_slice(&timers);
            data.extend_from_slice(&[0, 0, 0, 0]); // error, other len
        } else {
            data.extend_from_slice(&timers);
        }
        let mac = compute_tsig_mac("hmac-sha256", TEST_KEY, &data).unwrap();

        let mut rdata = alg;
        rdata.extend_from_slice(&timers);
        rdata.extend_from_slice(&(mac.len() as u16).to_be_bytes());
        rdata.extend_from_slice(&mac);
        rdata.extend_from_slice(&msg[0..2]);
        rdata.extend_from_slice(&[0, 0, 0, 0]);
        let arcount = u16::from_be_bytes([msg[10], msg[11]]);
        msg[10..12].copy_from_slice(&(arcount + 1).to_be_bytes());
        msg.extend_from_slice(&key);
        msg.extend_from_slice(&QTYPE_TSIG.to_be_bytes());
        msg.extend_from_slice(&CLASS_ANY.to_be_bytes());
        msg.extend_from_slice(&0u32.to_be_bytes());
        msg.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        msg.extend_from_slice(&rdata);
        mac
    }

    /// Serves `shape` (answers, signed?) as one TSIG-chained response stream.
    async fn serve_tsig(shape: Vec<(Vec<Vec<u8>>, bool)>) -> u16 {
        let mut queue: Option<std::collections::VecDeque<Vec<u8>>> = None;
        serve(move |query| {
            let queue = queue.get_or_insert_with(|| {
                let mut prior = parse_message(query).unwrap().tsig.unwrap().mac;
                let mut unsigned = Vec::new();
                let mut out = std::collections::VecDeque::new();
                for (i, (answers, signed)) in shape.iter().enumerate() {
                    let mut msg = response(answers, &[], 0);
                    if *signed {
                        prior = sign_response(&mut msg, &prior, &unsigned, i == 0);
                        unsigned.clear();
                    } else {
                        unsigned.extend_from_slice(&msg);
                    }
                    out.push_back(msg);
                }
                out
            });
            queue.pop_front()
        })
        .await
    }

    #[tokio::test]
    async fn tsig_chain_covers_unsigned_intermediate_messages() {
        let shapes = [
            vec![
                (vec![soa_rr(2), a_rr()], true),
                (vec![a_rr(), soa_rr(2)], true),
            ],
            vec![
                (vec![soa_rr(2)], true),
                (vec![a_rr()], false),
                (vec![a_rr()], false),
                (vec![a_rr(), soa_rr(2)], true),
            ],
        ];
        for shape in shapes {
            let port = serve_tsig(shape).await;
            let res = execute_axfr("127.0.0.1", port, "test.example.", Some(&test_tsig()))
                .await
                .unwrap();
            assert!(res.tsig_verified);
        }
    }

    #[tokio::test]
    async fn tsig_unsigned_final_message_is_rejected() {
        let shape = vec![
            (vec![soa_rr(2), a_rr()], true),
            (vec![a_rr(), soa_rr(2)], false),
        ];
        let port = serve_tsig(shape.clone()).await;
        let err = execute_axfr("127.0.0.1", port, "test.example.", Some(&test_tsig()))
            .await
            .unwrap_err();
        assert!(err.to_string().contains("final message"), "{err}");

        let port = serve_tsig(shape).await;
        let err = execute_ixfr("127.0.0.1", port, "test.example.", 1, Some(&test_tsig()))
            .await
            .unwrap_err();
        assert!(err.to_string().contains("final message"), "{err}");
    }

    #[tokio::test]
    async fn tsig_more_than_99_unsigned_messages_is_rejected() {
        let mut shape = vec![(vec![soa_rr(2)], true)];
        shape.extend((0..100).map(|_| (vec![a_rr()], false)));
        shape.push((vec![soa_rr(2)], true));
        let port = serve_tsig(shape).await;
        let err = execute_axfr("127.0.0.1", port, "test.example.", Some(&test_tsig()))
            .await
            .unwrap_err();
        assert!(err.to_string().contains("unsigned messages"), "{err}");
    }
}
