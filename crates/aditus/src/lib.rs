//! Aditus-RS core library.
//!
//! Types, trust state machine, and SQLite catalog. Faces (`aditus-mcp` / `aditus-cli` /
//! `aditus-api`) are thin adapters over this crate. See `docs/design.md` and
//! `docs/CHARTER.md`.

mod catalog;
mod error;
mod origin;
mod slug;
mod state;
mod types;

pub use catalog::{AddOpts, AddResult, Catalog, Entry, ScanJob};
pub use error::{AditusError, ErrorCode};
pub use origin::{canonicalize_origin, origin_is_file};
pub use slug::{slug_from, slug_with_generation};
pub use state::{apply, Event, Transition};
pub use types::{
    ArtifactKind, AuthScheme, EntryView, Face, JobKind, JobStatus, Recommendation, ScanMode,
    TrustState,
};
