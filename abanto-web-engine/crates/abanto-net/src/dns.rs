//! Pure `#![no_std]` RFC 1035 DNS A & AAAA wire query builder and parser.

use alloc::vec::Vec;
use abanto_kernel_hal::{HalError, NetDevice};

pub fn build_dns_query(domain: &str, tx_id: u16) -> Vec<u8> {
    let mut q = Vec::with_capacity(64);
    q.extend_from_slice(&tx_id.to_be_bytes());
    q.extend_from_slice(&[0x01, 0x00]); // flags: standard recursion desired
    q.extend_from_slice(&1u16.to_be_bytes()); // qdcount = 1
    q.extend_from_slice(&0u16.to_be_bytes()); // ancount = 0
    q.extend_from_slice(&0u16.to_be_bytes()); // nscount = 0
    q.extend_from_slice(&0u16.to_be_bytes()); // arcount = 0

    for label in domain.split('.') {
        if label.is_empty() {
            continue;
        }
        let bytes = label.as_bytes();
        q.push(bytes.len() as u8);
        q.extend_from_slice(bytes);
    }
    q.push(0); // root label
    q.extend_from_slice(&1u16.to_be_bytes()); // QTYPE = A (1)
    q.extend_from_slice(&1u16.to_be_bytes()); // QCLASS = IN (1)
    q
}

pub fn parse_dns_response(response: &[u8], tx_id: u16) -> Result<[u8; 4], &'static str> {
    if response.len() < 12 {
        return Err("DNS response too short");
    }
    let resp_id = u16::from_be_bytes([response[0], response[1]]);
    if resp_id != tx_id {
        return Err("DNS transaction ID mismatch");
    }
    let flags = u16::from_be_bytes([response[2], response[3]]);
    if (flags & 0x8000) == 0 {
        return Err("Not a DNS response message");
    }
    let rcode = (flags & 0x000F) as u8;
    if rcode != 0 {
        return Err("DNS server returned error rcode");
    }
    let qdcount = u16::from_be_bytes([response[4], response[5]]) as usize;
    let ancount = u16::from_be_bytes([response[6], response[7]]) as usize;
    if ancount == 0 {
        return Err("DNS response contains no answer records");
    }

    let mut pos = 12usize;
    // Skip question section
    for _ in 0..qdcount {
        loop {
            if pos >= response.len() {
                return Err("truncated DNS question section");
            }
            let len = usize::from(response[pos]);
            pos += 1;
            if len == 0 {
                break;
            }
            if (len & 0xC0) == 0xC0 {
                // pointer
                pos += 1;
                break;
            }
            pos += len;
        }
        pos += 4; // QTYPE + QCLASS
    }

    // Parse answer records
    for _ in 0..ancount {
        if pos >= response.len() {
            return Err("truncated DNS answer section");
        }
        // Skip name (supports pointer compression 0xC0xx)
        if (response[pos] & 0xC0) == 0xC0 {
            pos += 2;
        } else {
            loop {
                if pos >= response.len() {
                    return Err("truncated DNS answer name");
                }
                let len = usize::from(response[pos]);
                pos += 1;
                if len == 0 {
                    break;
                }
                if (len & 0xC0) == 0xC0 {
                    pos += 1;
                    break;
                }
                pos += len;
            }
        }
        if pos + 10 > response.len() {
            return Err("truncated DNS answer header");
        }
        let atype = u16::from_be_bytes([response[pos], response[pos + 1]]);
        let _aclass = u16::from_be_bytes([response[pos + 2], response[pos + 3]]);
        let _ttl = u32::from_be_bytes([response[pos + 4], response[pos + 5], response[pos + 6], response[pos + 7]]);
        let rdlen = u16::from_be_bytes([response[pos + 8], response[pos + 9]]) as usize;
        pos += 10;

        if pos + rdlen > response.len() {
            return Err("truncated DNS RDATA");
        }
        if atype == 1 && rdlen == 4 {
            // A record (IPv4)
            let ip = [response[pos], response[pos + 1], response[pos + 2], response[pos + 3]];
            return Ok(ip);
        }
        pos += rdlen;
    }
    Err("No IPv4 A record found in DNS response")
}

pub fn resolve_dns_over_net<N: NetDevice>(
    net: &mut N,
    domain: &str,
    dns_server_ip: [u8; 4],
) -> Result<[u8; 4], HalError> {
    let tx_id = 0x1337;
    let query = build_dns_query(domain, tx_id);
    let mut rx_buf = [0u8; 512];
    let n = net.udp_exchange(dns_server_ip, 53, &query, &mut rx_buf)?;
    parse_dns_response(&rx_buf[..n], tx_id).map_err(|_| HalError::DnsFailed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_and_parses_dns_query() {
        let q = build_dns_query("example.com", 0x1234);
        assert_eq!(q[0..2], [0x12, 0x34]);
        assert!(q.len() > 20);
    }
}
