use crate::config::AddressAction;
use hickory_proto::op::{Message, MessageType, OpCode, ResponseCode};
use hickory_proto::rr::rdata::{A, AAAA, PTR};
use hickory_proto::rr::{Name, RData, Record, RecordType};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

/// Rewrites a cached DNS wire response to match a client request's ID, RD flag, question casing,
/// and updated TTL (skipping EDNS0 OPT records).
pub fn rewrite_cached_response(wire: &[u8], req: &Message, new_ttl: u32) -> anyhow::Result<Vec<u8>> {
    let mut resp = Message::from_vec(wire)?;
    resp.set_id(req.id());
    resp.set_message_type(MessageType::Response);
    resp.set_recursion_desired(req.recursion_desired());
    resp.set_recursion_available(true);
    resp.set_truncated(false);

    // Preserve original question section casing
    resp.queries_mut().clear();
    for q in req.queries() {
        resp.add_query(q.clone());
    }

    for rec in resp.answers_mut() {
        if rec.record_type() != RecordType::OPT {
            rec.set_ttl(new_ttl);
        }
    }
    for rec in resp.name_servers_mut() {
        if rec.record_type() != RecordType::OPT {
            rec.set_ttl(new_ttl);
        }
    }
    for rec in resp.additionals_mut() {
        if rec.record_type() != RecordType::OPT {
            rec.set_ttl(new_ttl);
        }
    }

    // Mirror EDNS0 if the client included it and cached packet does not have OPT
    if req.extensions().is_some() && resp.extensions().is_none() {
        resp.set_edns(req.extensions().as_ref().unwrap().clone());
    }

    Ok(resp.to_vec()?)
}

fn base_response(req: &Message, rcode: ResponseCode) -> Message {
    let mut resp = Message::new();
    resp.set_id(req.id());
    resp.set_message_type(MessageType::Response);
    resp.set_op_code(req.op_code());
    resp.set_recursion_desired(req.recursion_desired());
    resp.set_recursion_available(true);
    resp.set_authoritative(false);
    resp.set_response_code(rcode);
    for q in req.queries() {
        resp.add_query(q.clone());
    }
    resp
}

pub fn build_local_ip_response(
    req: &Message,
    ipv4s: &[Ipv4Addr],
    ipv6s: &[Ipv6Addr],
    ttl: u32,
) -> anyhow::Result<(Vec<u8>, String)> {
    let mut resp = base_response(req, ResponseCode::NoError);
    resp.set_authoritative(true);
    let mut summary = Vec::new();

    if let Some(q) = req.queries().first() {
        let name = q.name().clone();
        match q.query_type() {
            RecordType::A => {
                for ip in ipv4s {
                    resp.add_answer(Record::from_rdata(name.clone(), ttl, RData::A(A(*ip))));
                    summary.push(ip.to_string());
                }
            }
            RecordType::AAAA => {
                for ip in ipv6s {
                    resp.add_answer(Record::from_rdata(name.clone(), ttl, RData::AAAA(AAAA(*ip))));
                    summary.push(ip.to_string());
                }
            }
            RecordType::ANY => {
                for ip in ipv4s {
                    resp.add_answer(Record::from_rdata(name.clone(), ttl, RData::A(A(*ip))));
                    summary.push(ip.to_string());
                }
                for ip in ipv6s {
                    resp.add_answer(Record::from_rdata(name.clone(), ttl, RData::AAAA(AAAA(*ip))));
                    summary.push(ip.to_string());
                }
            }
            _ => {}
        }
    }

    let text = if summary.is_empty() {
        "NODATA".to_string()
    } else {
        summary.join(", ")
    };
    Ok((resp.to_vec()?, text))
}

pub fn build_address_override_response(
    req: &Message,
    action: &AddressAction,
    ttl: u32,
) -> anyhow::Result<(Vec<u8>, String)> {
    match action {
        AddressAction::NxDomain => {
            let wire = build_nxdomain_response(req)?;
            Ok((wire, "NXDOMAIN".to_string()))
        }
        AddressAction::ZeroIp => {
            build_local_ip_response(req, &[Ipv4Addr::UNSPECIFIED], &[Ipv6Addr::UNSPECIFIED], ttl)
        }
        AddressAction::Ip(IpAddr::V4(v4)) => build_local_ip_response(req, &[*v4], &[], ttl),
        AddressAction::Ip(IpAddr::V6(v6)) => build_local_ip_response(req, &[], &[*v6], ttl),
    }
}

pub fn build_ptr_response(req: &Message, hostname: &str, ttl: u32) -> anyhow::Result<(Vec<u8>, String)> {
    let mut resp = base_response(req, ResponseCode::NoError);
    resp.set_authoritative(true);
    let fqdn = if hostname.ends_with('.') {
        hostname.to_string()
    } else {
        format!("{hostname}.")
    };
    let ptr_name = Name::from_str(&fqdn)?;
    if let Some(q) = req.queries().first() {
        resp.add_answer(Record::from_rdata(
            q.name().clone(),
            ttl,
            RData::PTR(PTR(ptr_name)),
        ));
    }
    Ok((resp.to_vec()?, hostname.to_string()))
}

pub fn build_nxdomain_response(req: &Message) -> anyhow::Result<Vec<u8>> {
    let resp = base_response(req, ResponseCode::NXDomain);
    Ok(resp.to_vec()?)
}

pub fn build_servfail_response(req: &Message) -> anyhow::Result<Vec<u8>> {
    let resp = base_response(req, ResponseCode::ServFail);
    Ok(resp.to_vec()?)
}

pub fn build_query_wire(domain: &str, qtype: u16, qclass: u16) -> anyhow::Result<Vec<u8>> {
    let mut msg = Message::new();
    msg.set_id(rand::random::<u16>());
    msg.set_message_type(MessageType::Query);
    msg.set_op_code(OpCode::Query);
    msg.set_recursion_desired(true);

    let fqdn = if domain.ends_with('.') {
        domain.to_string()
    } else {
        format!("{domain}.")
    };
    let name = Name::from_str(&fqdn)?;
    let mut q = hickory_proto::op::Query::query(name, RecordType::from(qtype));
    q.set_query_class(hickory_proto::rr::DNSClass::from(qclass));
    msg.add_query(q);
    Ok(msg.to_vec()?)
}

/// Extracts `(min_ttl, is_negative, human_summary)` from an upstream DNS response.
pub fn extract_min_ttl_and_summary(msg: &Message) -> (Option<u32>, bool, String) {
    let rcode = msg.response_code();
    let answers = msg.answers();
    let is_negative = rcode == ResponseCode::NXDomain
        || (rcode == ResponseCode::NoError && answers.is_empty());

    let mut min_ttl: Option<u32> = None;
    for rec in answers {
        if rec.record_type() != RecordType::OPT {
            let t = rec.ttl();
            min_ttl = Some(min_ttl.map_or(t, |cur| cur.min(t)));
        }
    }
    if min_ttl.is_none() {
        for rec in msg.name_servers() {
            if rec.record_type() == RecordType::SOA {
                min_ttl = Some(rec.ttl());
                break;
            }
        }
    }

    let summary = if rcode == ResponseCode::NXDomain {
        "NXDOMAIN".to_string()
    } else if rcode != ResponseCode::NoError {
        format!("{rcode:?}")
    } else if answers.is_empty() {
        "NODATA".to_string()
    } else {
        let mut parts: Vec<String> = Vec::new();
        for rec in answers.iter().take(4) {
            if let Some(data) = rec.data() {
                parts.push(data.to_string());
            }
        }
        if answers.len() > 4 {
            parts.push(format!("(+{})", answers.len() - 4));
        }
        parts.join(", ")
    };

    (min_ttl, is_negative, summary)
}

/// Truncates a UDP response with TC=1 if it exceeds the client's supported UDP payload size.
pub fn truncate_for_udp_if_needed(bytes: Vec<u8>, max_udp_size: usize) -> Vec<u8> {
    if bytes.len() <= max_udp_size {
        return bytes;
    }
    if let Ok(mut msg) = Message::from_vec(&bytes) {
        msg.set_truncated(true);
        msg.answers_mut().clear();
        msg.name_servers_mut().clear();
        msg.additionals_mut().clear();
        if let Ok(short) = msg.to_vec() {
            return short;
        }
    }
    bytes
}

pub fn max_udp_size_for_request(req: &Message) -> usize {
    req.extensions()
        .as_ref()
        .map(|edns| (edns.max_payload() as usize).clamp(512, 4096))
        .unwrap_or(512)
}
