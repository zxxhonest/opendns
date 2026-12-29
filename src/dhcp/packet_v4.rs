use std::net::Ipv4Addr;

pub const DHCP_MAGIC_COOKIE: [u8; 4] = [99, 130, 83, 99];

pub const OPT_SUBNET_MASK: u8 = 1;
pub const OPT_ROUTER: u8 = 3;
pub const OPT_DNS_SERVER: u8 = 6;
pub const OPT_HOSTNAME: u8 = 12;
pub const OPT_DOMAIN_NAME: u8 = 15;
pub const OPT_MTU: u8 = 26;
pub const OPT_BROADCAST: u8 = 28;
pub const OPT_NTP_SERVER: u8 = 42;
pub const OPT_REQUESTED_IP: u8 = 50;
pub const OPT_LEASE_TIME: u8 = 51;
pub const OPT_MESSAGE_TYPE: u8 = 53;
pub const OPT_SERVER_ID: u8 = 54;
pub const OPT_PARAM_REQ_LIST: u8 = 55;
pub const OPT_RENEWAL_TIME: u8 = 58;
pub const OPT_REBINDING_TIME: u8 = 59;
pub const OPT_CLIENT_ID: u8 = 61;
pub const OPT_END: u8 = 255;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum DhcpV4MessageType {
    Discover = 1,
    Offer = 2,
    Request = 3,
    Decline = 4,
    Ack = 5,
    Nak = 6,
    Release = 7,
    Inform = 8,
}

impl DhcpV4MessageType {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::Discover),
            2 => Some(Self::Offer),
            3 => Some(Self::Request),
            4 => Some(Self::Decline),
            5 => Some(Self::Ack),
            6 => Some(Self::Nak),
            7 => Some(Self::Release),
            8 => Some(Self::Inform),
            _ => None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct DhcpV4Packet {
    pub op: u8,
    pub htype: u8,
    pub hlen: u8,
    pub hops: u8,
    pub xid: u32,
    pub secs: u16,
    pub flags: u16,
    pub ciaddr: Ipv4Addr,
    pub yiaddr: Ipv4Addr,
    pub siaddr: Ipv4Addr,
    pub giaddr: Ipv4Addr,
    pub chaddr: [u8; 16],
    pub options: Vec<(u8, Vec<u8>)>,
}

impl DhcpV4Packet {
    pub fn parse(buf: &[u8]) -> Option<Self> {
        if buf.len() < 240 {
            return None;
        }
        if buf[236..240] != DHCP_MAGIC_COOKIE {
            return None;
        }
        let op = buf[0];
        let htype = buf[1];
        let hlen = buf[2];
        let hops = buf[3];
        let xid = u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]);
        let secs = u16::from_be_bytes([buf[8], buf[9]]);
        let flags = u16::from_be_bytes([buf[10], buf[11]]);
        let ciaddr = Ipv4Addr::new(buf[12], buf[13], buf[14], buf[15]);
        let yiaddr = Ipv4Addr::new(buf[16], buf[17], buf[18], buf[19]);
        let siaddr = Ipv4Addr::new(buf[20], buf[21], buf[22], buf[23]);
        let giaddr = Ipv4Addr::new(buf[24], buf[25], buf[26], buf[27]);
        let mut chaddr = [0u8; 16];
        chaddr.copy_from_slice(&buf[28..44]);

        let mut options = Vec::new();
        let mut i = 240;
        while i < buf.len() {
            let code = buf[i];
            i += 1;
            if code == 0 {
                continue; // PAD
            }
            if code == OPT_END {
                break;
            }
            if i >= buf.len() {
                break;
            }
            let len = buf[i] as usize;
            i += 1;
            if i + len > buf.len() {
                break;
            }
            options.push((code, buf[i..i + len].to_vec()));
            i += len;
        }

        Some(Self {
            op,
            htype,
            hlen,
            hops,
            xid,
            secs,
            flags,
            ciaddr,
            yiaddr,
            siaddr,
            giaddr,
            chaddr,
            options,
        })
    }

    pub fn serialize(&self) -> Vec<u8> {
        let mut out = vec![0u8; 240];
        out[0] = self.op;
        out[1] = self.htype;
        out[2] = self.hlen;
        out[3] = self.hops;
        out[4..8].copy_from_slice(&self.xid.to_be_bytes());
        out[8..10].copy_from_slice(&self.secs.to_be_bytes());
        out[10..12].copy_from_slice(&self.flags.to_be_bytes());
        out[12..16].copy_from_slice(&self.ciaddr.octets());
        out[16..20].copy_from_slice(&self.yiaddr.octets());
        out[20..24].copy_from_slice(&self.siaddr.octets());
        out[24..28].copy_from_slice(&self.giaddr.octets());
        out[28..44].copy_from_slice(&self.chaddr);
        out[236..240].copy_from_slice(&DHCP_MAGIC_COOKIE);

        for (code, data) in &self.options {
            if data.len() > 255 {
                continue;
            }
            out.push(*code);
            out.push(data.len() as u8);
            out.extend_from_slice(data);
        }
        out.push(OPT_END);
        // Pad to minimum 300 bytes for legacy BOOTP/DHCP clients
        if out.len() < 300 {
            out.resize(300, 0);
        }
        out
    }

    pub fn mac(&self) -> [u8; 6] {
        let mut m = [0u8; 6];
        m.copy_from_slice(&self.chaddr[..6]);
        m
    }

    pub fn option(&self, code: u8) -> Option<&[u8]> {
        self.options
            .iter()
            .find(|(c, _)| *c == code)
            .map(|(_, v)| v.as_slice())
    }

    pub fn message_type(&self) -> Option<DhcpV4MessageType> {
        let data = self.option(OPT_MESSAGE_TYPE)?;
        data.first().copied().and_then(DhcpV4MessageType::from_u8)
    }

    pub fn requested_ip(&self) -> Option<Ipv4Addr> {
        let data = self.option(OPT_REQUESTED_IP)?;
        if data.len() == 4 {
            Some(Ipv4Addr::new(data[0], data[1], data[2], data[3]))
        } else {
            None
        }
    }

    pub fn server_id(&self) -> Option<Ipv4Addr> {
        let data = self.option(OPT_SERVER_ID)?;
        if data.len() == 4 {
            Some(Ipv4Addr::new(data[0], data[1], data[2], data[3]))
        } else {
            None
        }
    }

    pub fn hostname(&self) -> Option<String> {
        let data = self.option(OPT_HOSTNAME)?;
        let s = std::str::from_utf8(data).ok()?.trim().trim_end_matches('\0');
        if s.is_empty() {
            None
        } else {
            Some(s.to_ascii_lowercase())
        }
    }

    pub fn client_id(&self) -> Option<Vec<u8>> {
        self.option(OPT_CLIENT_ID).map(|v| v.to_vec())
    }

    pub fn is_broadcast_flag(&self) -> bool {
        (self.flags & 0x8000) != 0
    }

    pub fn push_ip(&mut self, code: u8, ip: Ipv4Addr) {
        self.options.push((code, ip.octets().to_vec()));
    }

    pub fn push_ips(&mut self, code: u8, ips: &[Ipv4Addr]) {
        if ips.is_empty() {
            return;
        }
        let mut buf = Vec::with_capacity(ips.len() * 4);
        for ip in ips {
            buf.extend_from_slice(&ip.octets());
        }
        self.options.push((code, buf));
    }

    pub fn push_u32(&mut self, code: u8, val: u32) {
        self.options.push((code, val.to_be_bytes().to_vec()));
    }

    pub fn push_u16(&mut self, code: u8, val: u16) {
        self.options.push((code, val.to_be_bytes().to_vec()));
    }

    pub fn push_str(&mut self, code: u8, s: &str) {
        if !s.is_empty() && s.len() <= 255 {
            self.options.push((code, s.as_bytes().to_vec()));
        }
    }
}
