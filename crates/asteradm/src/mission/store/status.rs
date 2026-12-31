use std::fmt;

use super::Id;
use crate::Error;

pub(super) type StoredStatus = (u8, Option<(Id, Id)>);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::mission) enum IssuanceOperationStatus {
    Reserved,
    Generating,
    Staging { node: Id, bundle_hash: Id },
    Issued { node: Id, bundle_hash: Id },
    Exported { node: Id, bundle_hash: Id },
    Abandoned(Option<(Id, Id)>),
}

pub(super) enum Event {
    Begin,
    #[cfg(any(target_os = "linux", test))]
    Stage {
        node: Id,
        bundle_hash: Id,
    },
    Record {
        node: Id,
        bundle_hash: Id,
    },
    Export,
    Abandon,
    Replace,
}

impl IssuanceOperationStatus {
    pub(super) fn transition(self, event: Event) -> Result<Self, Error> {
        match (self, event) {
            (Self::Reserved, Event::Begin) => Ok(Self::Generating),
            #[cfg(any(target_os = "linux", test))]
            (Self::Generating, Event::Stage { node, bundle_hash }) => {
                Ok(Self::Staging { node, bundle_hash })
            }
            (Self::Generating, Event::Record { node, bundle_hash }) => {
                Ok(Self::Issued { node, bundle_hash })
            }
            (
                Self::Staging { node, bundle_hash },
                Event::Record {
                    node: n,
                    bundle_hash: h,
                },
            ) if n == node && h == bundle_hash => Ok(Self::Issued { node, bundle_hash }),
            (Self::Issued { node, bundle_hash }, Event::Export) => {
                Ok(Self::Exported { node, bundle_hash })
            }
            (Self::Exported { .. }, Event::Export) => Ok(self),
            (Self::Issued { .. } | Self::Exported { .. }, Event::Replace) => Ok(Self::Reserved),
            (Self::Issued { .. } | Self::Exported { .. }, Event::Abandon) => {
                Err(Error::AlreadyIssued)
            }
            (_, Event::Abandon) => Ok(Self::Abandoned(self.encode().1)),
            (Self::Abandoned(_), _) => Err(Error::Abandoned),
            (Self::Generating, _) => Err(Error::InterruptedGeneration),
            (_, Event::Replace) => Err(Error::PendingReplacement),
            _ => Err(Error::InvalidLedger("unexpected issuance outcome")),
        }
    }

    pub(super) fn encode(self) -> StoredStatus {
        match self {
            Self::Reserved => (1, None),
            Self::Generating => (2, None),
            Self::Issued { node, bundle_hash } => (3, Some((node, bundle_hash))),
            Self::Staging { node, bundle_hash } => (4, Some((node, bundle_hash))),
            Self::Exported { node, bundle_hash } => (5, Some((node, bundle_hash))),
            Self::Abandoned(record) => (6, record),
        }
    }

    pub(super) fn decode(value: StoredStatus) -> Result<Self, Error> {
        match value {
            (1, None) => Ok(Self::Reserved),
            (2, None) => Ok(Self::Generating),
            (3, Some((node, bundle_hash))) => Ok(Self::Issued { node, bundle_hash }),
            (4, Some((node, bundle_hash))) => Ok(Self::Staging { node, bundle_hash }),
            (5, Some((node, bundle_hash))) => Ok(Self::Exported { node, bundle_hash }),
            (6, record) => Ok(Self::Abandoned(record)),
            (1..=5, _) => Err(Error::InvalidLedger("inconsistent issuance outcome")),
            (tag, _) => Err(Error::UnknownStatus(tag)),
        }
    }
}

impl fmt::Display for IssuanceOperationStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Reserved => "reserved",
            Self::Generating => "generating",
            Self::Staging { .. } => "staging",
            Self::Issued { .. } => "issued",
            Self::Exported { .. } => "exported",
            Self::Abandoned(_) => "abandoned",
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
        (issued.transition(Event::Export).unwrap(), "exported"),
        (Abandoned(None), "abandoned"),
        (
            Staging {
                node: [1; 32],
                bundle_hash: [2; 32],
            },
            "staging",
        ),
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
    assert!(issued.transition(Event::Abandon).is_err());
    assert_eq!(
        Generating.transition(Event::Abandon).unwrap(),
        Abandoned(None)
    );
    assert!(IssuanceOperationStatus::decode((7, None)).is_err());
}
