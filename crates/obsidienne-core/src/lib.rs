//! Moteur du coffre d'Obsidienne (jalon O.2) : ce que `vaultd` emploiera,
//! sans Silex. Le stockage, le compteur anti-retour, l'horloge et la
//! vérification des tickets sont des traits que l'appelant fournit ; des
//! simulations en mémoire servent aux tests et au fuzzing.
//!
//! `#![no_std]` + `alloc`, sans `unsafe`. Aucun secret dans une erreur ni
//! dans un `Debug`.
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod binding;
pub mod clock;
pub mod counter;
pub mod entries;
pub mod fill;
pub mod session;
pub mod store;
pub mod ticket;
pub mod vault;
