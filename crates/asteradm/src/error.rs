use std::io;

#[derive(Debug, thiserror::Error)]
pub(crate) enum Error {
    #[error("{0}")]
    Internal(String),
    #[error(transparent)]
    Io(#[from] io::Error),
    #[error(transparent)]
    Os(#[from] rustix::io::Errno),
    #[error(transparent)]
    Random(#[from] getrandom::Error),
    #[error(transparent)]
    Provisioning(#[from] aster_mesh::engine::EnvelopeError),
    #[error(transparent)]
    NodeStore(#[from] aster_redb_store::StoreError),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
    #[error(transparent)]
    Database(#[from] redb::DatabaseError),
    #[error(transparent)]
    Table(#[from] redb::TableError),
    #[error(transparent)]
    Storage(#[from] redb::StorageError),
    #[error(transparent)]
    Transaction(#[from] redb::TransactionError),
    #[error(transparent)]
    Commit(#[from] redb::CommitError),
    #[cfg(any(target_os = "linux", test))]
    #[error(transparent)]
    Systemd(#[from] SystemdError),

    #[error("cannot write output")]
    WriteOutput,
    #[error("state must name a node directory")]
    InvalidStateDirectory,
    #[error("{0} already exists")]
    AlreadyExists(&'static str),
    #[error(
        "node label must start with an ASCII letter or digit and contain only ASCII letters, digits, dots, and hyphens"
    )]
    InvalidNodeLabel,
    #[error("{0}")]
    InvalidPath(String),
    #[error("--storage none requires --root-secret")]
    MissingRootSecret,
    #[error("--storage none writes raw bytes and cannot use --json or --authority")]
    IncompatibleRawOutput,
    #[error("mission root secret must be exactly 32 bytes")]
    InvalidSecretLength,

    #[error("grant must be type:scope:epochs[:topics]")]
    InvalidGrant,
    #[error("grant type must be member, relay, or content-only; relay grants do not accept topics")]
    InvalidGrantKind,
    #[error("invalid grant epoch: {0}")]
    InvalidEpoch(#[from] std::num::ParseIntError),
    #[error("invalid grant name: {0}")]
    InvalidGrantName(String),
    #[error("at least one grant is required")]
    MissingGrant,
    #[error("choose an export path outside the pending recovery directory")]
    ReservedDirectory,
    #[error("expected a bundle file name")]
    InvalidExportPath,
    #[error("output path already exists")]
    OutputExists,
    #[error("cannot verify recorded export: reconcile the original bundle")]
    ExportUnavailable,
    #[error("expected a private, owner-only export for verification")]
    InsecureExport,
    #[error("export differs from recorded issuance: reconcile the original bundle")]
    ExportMismatch,
    #[error(
        "issuance {serial} recorded but export failed: {source}. Reconcile the original bundle"
    )]
    ExportFailed {
        serial: uuid::Uuid,
        source: io::Error,
    },

    #[error("missing authority.redb: check the authority path or recover the ledger")]
    MissingLedger,
    #[error("use the authority owner's account and a directory with mode 0700")]
    InsecureDirectory,
    #[error("expected a private, owner-only authority.redb file with mode 0600")]
    InsecureLedger,
    #[error("unsupported authority ledger version {0}")]
    UnsupportedVersion(u32),
    #[error("ledger belongs to a different authority")]
    WrongAuthority,
    #[error("inconsistent authority ledger: {0}")]
    InvalidLedger(&'static str),
    #[error("missing or inconsistent recipient registry")]
    InvalidRegistry,
    #[error("node request changed: use --replace-identity with a fresh output path")]
    RequestChanged,
    #[error("no existing identity to replace")]
    NoIdentity,
    #[error("replacement requires a fresh export path")]
    ReusedPath,
    #[error("reconcile the previous operation before replacement")]
    PendingReplacement,
    #[error("interrupted generation: use mission status and review before mission abandon")]
    InterruptedGeneration,
    #[error("mission cleanup requires --force")]
    ForceRequired,
    #[error("no operation for this node label")]
    UnknownNode,
    #[error("serial does not match the current operation")]
    WrongSerial,
    #[error("cannot abandon a recorded issuance")]
    AlreadyIssued,
    #[error("operation abandoned: authorize a new request with a fresh output path")]
    Abandoned,
    #[error("retry with the original output path")]
    WrongExportPath,
    #[error("retry with --storage systemd to recover the bundle")]
    NeedsSystemd,
    #[error("recovery copy is missing or damaged: inspect the operation with mission status")]
    InvalidRecovery,
    #[error("expected a private, owner-only recovery file with mode 0600")]
    InsecureRecovery,
    #[error("serial already reserved")]
    SerialConflict,
    #[error("unknown issuance status {0}")]
    UnknownStatus(u8),
}

#[cfg(any(target_os = "linux", test))]
#[derive(Debug, thiserror::Error)]
pub(crate) enum SystemdError {
    #[error("initialization failed and the partial file could not be removed")]
    CleanupFailed,
    #[error("systemd credential is too large")]
    CredentialTooLarge,
    #[error("systemd returned an invalid mission root secret")]
    InvalidSecret,
    #[error("systemd credentials Varlink service unavailable")]
    Unavailable,
    #[error("{0} failed")]
    CallFailed(&'static str),
    #[error("{0} returned an invalid response")]
    InvalidResponse(&'static str),
    #[error("unsupported systemd library. For 256+ check the credentials Varlink socket")]
    UnsupportedLibrary,
    #[error("systemd library does not export {0}")]
    MissingSymbol(&'static str),
    #[error("ambiguous systemd shared library")]
    AmbiguousLibrary,
    #[error("no supported systemd credentials library or Varlink socket")]
    MissingLibrary,
    #[error("systemd 252–255 host credentials require root")]
    RootRequired,
    #[error("untrusted systemd shared library")]
    UntrustedLibrary,
    #[error("invalid systemd credential")]
    InvalidCredential,
    #[error("expected a systemd host credential")]
    ExpectedHostCredential,
    #[error("systemd host credential operation failed")]
    HostOperationFailed,
}

impl Error {
    pub(crate) fn internal(error: impl std::fmt::Display) -> Self {
        Self::Internal(error.to_string())
    }
}
