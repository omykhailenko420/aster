use flatbuffers::FlatBufferBuilder;

use super::Grant;
use crate::Error;

#[rustfmt::skip]
#[allow(unsafe_code, dead_code, clippy::all)]
#[path = "request_generated.rs"]
mod fb;

pub(in crate::mission) use fb::GrantKind;

pub(super) fn encode(
    node: &str,
    grants: &[Grant],
    control_authority: bool,
) -> FlatBufferBuilder<'static> {
    let mut b = FlatBufferBuilder::new();
    let mut offsets = Vec::with_capacity(grants.len());
    for grant in grants {
        let topics: Vec<_> = grant
            .topics
            .iter()
            .map(|topic| b.create_string(topic))
            .collect();
        let args = fb::GrantArgs {
            kind: grant.kind,
            scope: Some(b.create_string(&grant.scope)),
            epochs: Some(b.create_vector(&grant.epochs)),
            topics: Some(b.create_vector(&topics)),
        };
        offsets.push(fb::Grant::create(&mut b, &args));
    }
    let args = fb::IssuanceRequestArgs {
        node: Some(b.create_string(node)),
        grants: Some(b.create_vector(&offsets)),
        control_authority,
    };
    let request = fb::IssuanceRequest::create(&mut b, &args);
    fb::finish_issuance_request_buffer(&mut b, request);
    b
}

pub(super) fn decode(bytes: &[u8]) -> Result<fb::IssuanceRequest<'_>, Error> {
    if bytes.len() < 8 || !fb::issuance_request_buffer_has_identifier(bytes) {
        return Err(Error::InvalidLedger("unknown request format"));
    }
    let request = fb::root_as_issuance_request(bytes)
        .map_err(|_| Error::InvalidLedger("malformed request"))?;
    if request.grants().is_empty()
        || request.grants().iter().any(|g| {
            !matches!(
                g.kind(),
                GrantKind::Member | GrantKind::Relay | GrantKind::ContentOnly
            )
        })
    {
        return Err(Error::InvalidLedger("invalid stored grants"));
    }
    Ok(request)
}

pub(super) fn format_grants(request: &fb::IssuanceRequest<'_>) -> Vec<String> {
    request
        .grants()
        .iter()
        .map(|grant| {
            let kind = match grant.kind() {
                GrantKind::Member => "member",
                GrantKind::Relay => "relay",
                GrantKind::ContentOnly => "content-only",
                _ => unreachable!(),
            };
            let epochs = grant
                .epochs()
                .iter()
                .map(|e| e.to_string())
                .collect::<Vec<_>>()
                .join(",");
            let mut text = format!("{kind}:{}:{epochs}", grant.scope());
            if !grant.topics().is_empty() {
                text.push(':');
                text.push_str(&grant.topics().iter().collect::<Vec<_>>().join(","));
            }
            text
        })
        .collect()
}

#[test]
fn round_trip_and_reject_truncated_request() {
    let grants = crate::mission::issue::parse_grants(&["member:team:2,1:t".into()]).unwrap();
    let buffer = encode("node", &grants, true);
    let bytes = buffer.finished_data();
    let request = decode(bytes).unwrap();
    let grant = request.grants().get(0);
    assert!(request.control_authority());
    assert_eq!(request.node(), "node");
    assert_eq!(grant.kind(), GrantKind::Member);
    assert_eq!(grant.scope(), "team");
    assert_eq!(grant.epochs().iter().collect::<Vec<_>>(), [1, 2]);
    assert_eq!(grant.topics().get(0), "t");
    assert!(decode(&bytes[..bytes.len() / 2]).is_err());
}
