use std::fmt;

use super::Id;
use crate::Error;

pub(super) type StoredStatus = (u8, Option<(Id, Id)>);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum IssuanceOperationStatus {
    Reserved,
    Generating,
    Issued { node: Id, bundle_hash: Id },
}

pub(super) enum Event {
    Begin,
    Record { node: Id, bundle_hash: Id },
    Replace,
}

impl IssuanceOperationStatus {
    pub(super) fn transition(self, event: Event) -> Result<Self, Error> {
        match (self, event) {
            (Self::Reserved, Event::Begin) => Ok(Self::Generating),
            (Self::Generating, Event::Record { node, bundle_hash }) => {
                Ok(Self::Issued { node, bundle_hash })
            }
            (Self::Issued { .. }, Event::Begin) => Ok(self),
            (Self::Issued { .. }, Event::Replace) => Ok(Self::Reserved),
            (Self::Generating, _) => Err(Error::InterruptedGeneration),
            (Self::Reserved, Event::Replace) => Err(Error::PendingReplacement),
            (_, Event::Record { .. }) => Err(Error::InvalidLedger("unexpected issuance outcome")),
        }
    }

    pub(super) fn encode(self) -> StoredStatus {
        match self {
            Self::Reserved => (1, None),
            Self::Generating => (2, None),
            Self::Issued { node, bundle_hash } => (3, Some((node, bundle_hash))),
        }
    }

    pub(super) fn decode(value: StoredStatus) -> Result<Self, Error> {
        match value {
            (1, None) => Ok(Self::Reserved),
            (2, None) => Ok(Self::Generating),
            (3, Some((node, bundle_hash))) => Ok(Self::Issued { node, bundle_hash }),
            (1..=3, _) => Err(Error::InvalidLedger("inconsistent issuance outcome")),
            (tag, _) => Err(Error::UnknownStatus(tag)),
        }
    }
}

impl fmt::Display for IssuanceOperationStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Reserved => "reserved",
            Self::Generating => "generating",
            Self::Issued { .. } => "issued",
        })
    }
}

#[test]
fn status_round_trip_and_invalid_transitions() {
    use IssuanceOperationStatus::*;
    let outcome = Event::Record {
        node: [1; 32],
        bundle_hash: [2; 32],
    };
    let issued = Generating.transition(outcome).unwrap();
    for (status, name) in [
        (Reserved, "reserved"),
        (Generating, "generating"),
        (issued, "issued"),
    ] {
        assert_eq!(status.to_string(), name);
        assert_eq!(
            IssuanceOperationStatus::decode(status.encode()).unwrap(),
            status
        );
    }
    assert!(Reserved.transition(Event::Replace).is_err());
    assert!(Generating.transition(Event::Replace).is_err());
    assert!(IssuanceOperationStatus::decode((3, None)).is_err());
    assert!(IssuanceOperationStatus::decode((4, None)).is_err());
}
