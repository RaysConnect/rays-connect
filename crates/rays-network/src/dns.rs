//! Validate DNS messages from both the physical interface and a tunneled resolver.
use anyhow::{ensure, Context};
use hickory_proto::{
    op::{Message, MessageType, OpCode, ResponseCode},
    rr::{
        rdata::{A, AAAA},
        DNSClass, Name, RData, RecordType,
    },
};
use std::net::IpAddr;
pub(crate) const MAX_RESULTS: usize = 16;

pub(crate) fn validate_response(
    bytes: &[u8],
    id: u16,
    qname: &Name,
    record_type: RecordType,
) -> anyhow::Result<Message> {
    let response = Message::from_vec(bytes).context("invalid DNS response")?;
    ensure!(response.metadata.id == id, "DNS transaction ID mismatch");
    ensure!(
        response.metadata.message_type == MessageType::Response,
        "DNS reply is not a response"
    );
    ensure!(
        response.metadata.op_code == OpCode::Query,
        "unexpected DNS opcode"
    );
    ensure!(
        response.metadata.response_code == ResponseCode::NoError,
        "DNS lookup failed"
    );
    ensure!(
        response.queries.len() == 1,
        "DNS response has an invalid question count"
    );
    let question = &response.queries[0];
    ensure!(
        canonical_name(question.name()) == canonical_name(qname),
        "DNS question name mismatch"
    );
    ensure!(
        question.query_type() == record_type && question.query_class() == DNSClass::IN,
        "DNS question type mismatch"
    );
    Ok(response)
}

fn canonical_name(name: &Name) -> String {
    name.to_ascii().trim_end_matches('.').to_ascii_lowercase()
}

pub(crate) fn extract_addresses(
    response: &Message,
    qname: &Name,
    record_type: RecordType,
) -> Vec<IpAddr> {
    let mut allowed_names = std::collections::HashSet::from([canonical_name(qname)]);
    for _ in 0..8 {
        let before = allowed_names.len();
        for record in &response.answers {
            if !allowed_names.contains(&canonical_name(&record.name)) {
                continue;
            }
            if let RData::CNAME(cname) = &record.data {
                allowed_names.insert(canonical_name(&cname.0));
            }
        }
        if allowed_names.len() == before {
            break;
        }
    }
    let mut seen = std::collections::HashSet::new();
    response
        .answers
        .iter()
        .filter_map(|record| {
            if !allowed_names.contains(&canonical_name(&record.name)) {
                return None;
            }
            let address = match (record_type, &record.data) {
                (RecordType::A, RData::A(A(address))) => Some(IpAddr::V4(*address)),
                (RecordType::AAAA, RData::AAAA(AAAA(address))) => Some(IpAddr::V6(*address)),
                _ => None,
            }?;
            seen.insert(address).then_some(address)
        })
        .take(MAX_RESULTS)
        .collect()
}
