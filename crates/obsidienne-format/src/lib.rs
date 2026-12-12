//! Format v1 du coffre d'Obsidienne (`docs/design/format.md`) : encodage
//! canonique (une valeur, un seul encodage accepté), en-tête et catalogue,
//! entrées, anti-retour arrière. Toute entrée est hostile : décodage borné
//! avant allocation, sous un compteur de travail, sans panique.
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

mod budget;
pub mod catalogue;
pub mod crypto;
pub mod entry;
mod error;
pub mod head;
pub mod keys;
pub mod limits;
pub mod pad;
mod reader;
mod rollback;
pub mod text;
mod writer;

pub use budget::Budget;
pub use catalogue::{Catalogue, EntryId, Kind, Link, Meta, Record, Settings};
pub use entry::{EntryBody, Field, Totp, TotpAlgorithm};
pub use error::FormatError;
pub use rollback::{RollbackRecord, check_rollback};
pub use text::Text;
