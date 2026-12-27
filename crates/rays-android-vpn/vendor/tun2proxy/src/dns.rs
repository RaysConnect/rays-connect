use hickory_proto::{
    op::{Message, MessageType, ResponseCode},
    rr::{
        DNSClass, Name, RData, Record,
        rdata::{A, AAAA},
    },
};
use std::{net::IpAddr, str::FromStr};

pub fn build_dns_response(mut request: Message, domain: &str, ip: IpAddr, ttl: u32) -> Result<Message, String> {
    let name = Name::from_str(domain).map_err(|e| e.to_string())?;
    let record = match ip {
        IpAddr::V4(ip) => Record::from_rdata(name.clone(), ttl, RData::A(A(ip))),
        IpAddr::V6(ip) => Record::from_rdata(name, ttl, RData::AAAA(AAAA(ip))),
    };

    // We must indicate that this message is a response. Otherwise, implementations may not
    // recognize it.
    request.metadata.message_type = MessageType::Response;

    // Virtual DNS synthesizes only the address family in its pool. Returning
    // an A answer to AAAA/HTTPS queries is not a valid negative response and
    // causes some application resolvers to retry instead of using IPv4.
    let requested = request.queries.first().is_some_and(|query| {
        query.query_class() == DNSClass::IN && query.query_type() == record.record_type()
    });
    request.answers.clear();
    request.authorities.clear();
    request.additionals.clear();
    request.metadata.response_code = ResponseCode::NoError;
    request.metadata.recursion_available = true;
    if requested {
        request.add_answer(record);
    }
    Ok(request)
}

#[cfg(test)]
mod response_tests {
    use super::*;
    use hickory_proto::{op::Query, rr::RecordType};

    #[test]
    fn virtual_address_answers_only_the_requested_family() {
        for kind in [RecordType::A, RecordType::AAAA, RecordType::HTTPS] {
            let mut query = Message::new(42, MessageType::Query, hickory_proto::op::OpCode::Query);
            query.add_query(Query::query(Name::from_str("i.instagram.com.").unwrap(), kind));
            let response = build_dns_response(query, "i.instagram.com.", "198.18.0.1".parse().unwrap(), 60).unwrap();
            let decoded = Message::from_vec(&response.to_vec().unwrap()).unwrap();
            assert_eq!(decoded.metadata.message_type, MessageType::Response);
            assert_eq!(decoded.metadata.response_code, ResponseCode::NoError);
            assert_eq!(decoded.queries[0].query_type(), kind);
            assert_eq!(decoded.answers.len(), usize::from(kind == RecordType::A));
            assert!(decoded.metadata.recursion_available);
        }
    }
}

pub fn remove_ipv6_entries(message: &mut Message) {
    message.answers.retain(|answer| !matches!(&answer.data, RData::AAAA(_)));
}

pub fn extract_ipaddr_from_dns_message(message: &Message) -> Result<IpAddr, String> {
    if message.metadata.response_code != ResponseCode::NoError {
        return Err(format!("{:?}", message.metadata.response_code));
    }
    let mut cname = None;
    for answer in &message.answers {
        match &answer.data {
            RData::A(addr) => {
                return Ok(IpAddr::V4((*addr).into()));
            }
            RData::AAAA(addr) => {
                return Ok(IpAddr::V6((*addr).into()));
            }
            RData::CNAME(name) => {
                cname = Some(name.to_utf8());
            }
            _ => {}
        }
    }
    if let Some(cname) = cname {
        return Err(cname);
    }
    Err(format!("{:?}", message.answers))
}

pub fn extract_domain_from_dns_message(message: &Message) -> Result<String, String> {
    let query = message.queries.first().ok_or("DnsRequest no query body")?;
    let name = query.name().to_string();
    Ok(name)
}

pub fn parse_data_to_dns_message(data: &[u8], used_by_tcp: bool) -> Result<Message, String> {
    if used_by_tcp {
        if data.len() < 2 {
            return Err("invalid dns data".into());
        }
        let len = u16::from_be_bytes([data[0], data[1]]) as usize;
        let data = data.get(2..len + 2).ok_or("invalid dns data")?;
        return parse_data_to_dns_message(data, false);
    }
    let message = Message::from_vec(data).map_err(|e| e.to_string())?;
    Ok(message)
}
