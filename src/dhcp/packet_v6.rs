use std::net::Ipv6Addr;

pub const MSG_SOLICIT: u8 = 1;
pub const MSG_ADVERTISE: u8 = 2;
pub const MSG_REQUEST: u8 = 3;
pub const MSG_CONFIRM: u8 = 4;
pub const MSG_RENEW: u8 = 5;
pub const MSG_REBIND: u8 = 6;
pub const MSG_REPLY: u8 = 7;
pub const MSG_RELEASE: u8 = 8;
pub const MSG_DECLINE: u8 = 9;
pub const MSG_INFORMATION_REQUEST: u8 = 11;

pub const OPT6_CLIENTID: u16 = 1;
pub const OPT6_SERVERID: u16 = 2;
pub const OPT6_IA_NA: u16 = 3;
pub const OPT6_IAADDR: u16 = 5;
pub const OPT6_PREFERENCE: u16 = 7;
pub const OPT6_STATUS_CODE: u16 = 13;
pub const OPT6_RAPID_COMMIT: u16 = 14;
pub const OPT6_DNS_SERVERS: u16 = 23;
pub const OPT6_DOMAIN_LIST: u16 = 24;
pub const OPT6_CLIENT_FQDN: u16 = 39;

pub const STATUS6_SUCCESS: u16 = 0;
pub const STATUS6_NO_ADDRS_AVAIL: u16 = 2;

#[derive(Debug, Clone)]
pub struct DhcpV6Packet {
    pub msg_type: u8,
    pub tx_id: [u8; 3],
    pub options: Vec<(u16, Vec<u8>)>,
}

#[derive(Debug, Clone)]
pub struct IaNaOption {
    pub iaid: u32,
    pub t1: u32,
    pub t2: u32,
    pub requested_ip: Option<Ipv6Addr>,
}

impl DhcpV6Packet {
    pub fn parse(buf: &[u8]) -> Option<Self> {
        if buf.len() < 4 {
            return None;
        }
        let msg_type = buf[0];
        let tx_id = [buf[1], buf[2], buf[3]];
        let options = parse_options_v6(&buf[4..]);
        Some(Self {
            msg_type,
            tx_id,
            options,
        })
    }

    pub fn serialize(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(64);
        out.push(self.msg_type);
        out.extend_from_slice(&self.tx_id);
        for (code, data) in &self.options {
            if data.len() > u16::MAX as usize {
                continue;
            }
            out.extend_from_slice(&code.to_be_bytes());
            out.extend_from_slice(&(data.len() as u16).to_be_bytes());
            out.extend_from_slice(data);
        }
        out
    }

    pub fn option(&self, code: u16) -> Option<&[u8]> {
        self.options
            .iter()
            .find(|(c, _)| *c == code)
            .map(|(_, v)| v.as_slice())
    }

    pub fn has_option(&self, code: u16) -> bool {
        self.options.iter().any(|(c, _)| *c == code)
    }

    pub fn client_duid(&self) -> Option<Vec<u8>> {
        self.option(OPT6_CLIENTID).map(|v| v.to_vec())
    }

    pub fn server_duid(&self) -> Option<&[u8]> {
        self.option(OPT6_SERVERID)
    }

    pub fn ia_nas(&self) -> Vec<IaNaOption> {
        self.options
            .iter()
            .filter(|(c, _)| *c == OPT6_IA_NA)
            .filter_map(|(_, data)| {
                if data.len() < 12 {
                    return None;
                }
                let iaid = u32::from_be_bytes([data[0], data[1], data[2], data[3]]);
                let t1 = u32::from_be_bytes([data[4], data[5], data[6], data[7]]);
                let t2 = u32::from_be_bytes([data[8], data[9], data[10], data[11]]);
                let sub = parse_options_v6(&data[12..]);
                let requested_ip = sub.iter().find(|(sc, _)| *sc == OPT6_IAADDR).and_then(|(_, sv)| {
                    if sv.len() >= 16 {
                        let mut octets = [0u8; 16];
                        octets.copy_from_slice(&sv[..16]);
                        Some(Ipv6Addr::from(octets))
                    } else {
                        None
                    }
                });
                Some(IaNaOption {
                    iaid,
                    t1,
                    t2,
                    requested_ip,
                })
            })
            .collect()
    }

    /// Parses RFC 4704 Client FQDN (Option 39) domain name.
    pub fn client_fqdn(&self) -> Option<String> {
        let data = self.option(OPT6_CLIENT_FQDN)?;
        if data.len() < 2 {
            return None;
        }
        decode_dns_name(&data[1..])
    }
}

pub fn parse_options_v6(mut buf: &[u8]) -> Vec<(u16, Vec<u8>)> {
    let mut out = Vec::new();
    while buf.len() >= 4 {
        let code = u16::from_be_bytes([buf[0], buf[1]]);
        let len = u16::from_be_bytes([buf[2], buf[3]]) as usize;
        if buf.len() < 4 + len {
            break;
        }
        out.push((code, buf[4..4 + len].to_vec()));
        buf = &buf[4 + len..];
    }
    out
}

pub fn build_ia_na_with_addr(
    iaid: u32,
    ip: Ipv6Addr,
    preferred_secs: u32,
    valid_secs: u32,
) -> (u16, Vec<u8>) {
    let t1 = if valid_secs == u32::MAX {
        u32::MAX
    } else {
        preferred_secs / 2
    };
    let t2 = if valid_secs == u32::MAX {
        u32::MAX
    } else {
        (preferred_secs as u64 * 4 / 5) as u32
    };

    let mut iaaddr = Vec::with_capacity(24);
    iaaddr.extend_from_slice(&ip.octets());
    iaaddr.extend_from_slice(&preferred_secs.to_be_bytes());
    iaaddr.extend_from_slice(&valid_secs.to_be_bytes());

    let mut body = Vec::with_capacity(12 + 4 + iaaddr.len());
    body.extend_from_slice(&iaid.to_be_bytes());
    body.extend_from_slice(&t1.to_be_bytes());
    body.extend_from_slice(&t2.to_be_bytes());
    body.extend_from_slice(&OPT6_IAADDR.to_be_bytes());
    body.extend_from_slice(&(iaaddr.len() as u16).to_be_bytes());
    body.extend_from_slice(&iaaddr);

    (OPT6_IA_NA, body)
}

pub fn build_ia_na_status(iaid: u32, status_code: u16, msg: &str) -> (u16, Vec<u8>) {
    let mut sc = Vec::with_capacity(2 + msg.len());
    sc.extend_from_slice(&status_code.to_be_bytes());
    sc.extend_from_slice(msg.as_bytes());

    let mut body = Vec::with_capacity(12 + 4 + sc.len());
    body.extend_from_slice(&iaid.to_be_bytes());
    body.extend_from_slice(&0u32.to_be_bytes());
    body.extend_from_slice(&0u32.to_be_bytes());
    body.extend_from_slice(&OPT6_STATUS_CODE.to_be_bytes());
    body.extend_from_slice(&(sc.len() as u16).to_be_bytes());
    body.extend_from_slice(&sc);

    (OPT6_IA_NA, body)
}

pub fn build_status_option(status_code: u16, msg: &str) -> (u16, Vec<u8>) {
    let mut sc = Vec::with_capacity(2 + msg.len());
    sc.extend_from_slice(&status_code.to_be_bytes());
    sc.extend_from_slice(msg.as_bytes());
    (OPT6_STATUS_CODE, sc)
}

/// Encodes a list of domain names in RFC 1035 wire label format (used for DHCPv6 Opt 24 & RA DNSSL Opt 31).
pub fn encode_dns_search_list(domains: &[String]) -> Vec<u8> {
    let mut out = Vec::new();
    for dom in domains {
        let trimmed = dom.trim().trim_matches('.');
        if trimmed.is_empty() {
            continue;
        }
        for label in trimmed.split('.') {
            if !label.is_empty() && label.len() <= 63 {
                out.push(label.len() as u8);
                out.extend_from_slice(label.as_bytes());
            }
        }
        out.push(0);
    }
    out
}

pub fn decode_dns_name(buf: &[u8]) -> Option<String> {
    let mut labels = Vec::new();
    let mut i = 0usize;
    while i < buf.len() {
        let len = buf[i] as usize;
        i += 1;
        if len == 0 {
            break;
        }
        if i + len > buf.len() {
            return None;
        }
        let s = std::str::from_utf8(&buf[i..i + len]).ok()?;
        labels.push(s.to_ascii_lowercase());
        i += len;
    }
    if labels.is_empty() {
        None
    } else {
        Some(labels.join("."))
    }
}

/// Generates a deterministic DUID-LL (type 3, Ethernet htype 1) for the DHCPv6 server.
pub fn server_duid_ll(mac: [u8; 6]) -> Vec<u8> {
    let mut duid = Vec::with_capacity(10);
    duid.extend_from_slice(&3u16.to_be_bytes()); // DUID-LL
    duid.extend_from_slice(&1u16.to_be_bytes()); // Ethernet
    duid.extend_from_slice(&mac);
    duid
}

/// Extracts MAC address from a client DUID-LLT (type 1) or DUID-LL (type 3) when Ethernet.
pub fn extract_mac_from_duid(duid: &[u8]) -> Option<[u8; 6]> {
    if duid.len() >= 14 && duid[0] == 0 && duid[1] == 1 && duid[2] == 0 && duid[3] == 1 {
        let mut mac = [0u8; 6];
        mac.copy_from_slice(&duid[8..14]);
        Some(mac)
    } else if duid.len() >= 10 && duid[0] == 0 && duid[1] == 3 && duid[2] == 0 && duid[3] == 1 {
        let mut mac = [0u8; 6];
        mac.copy_from_slice(&duid[4..10]);
        Some(mac)
    } else {
        None
    }
}
