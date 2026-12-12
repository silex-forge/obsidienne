//! Tickets (conception D4, D7, exigence X3) : la preuve, émise hors du
//! moteur, que l'utilisateur vient de consentir à **une** remise ou de
//! s'authentifier pour **une** action. Sur Silex, le compositeur émet les
//! tickets de consentement et `accountd` ceux de réauthentification ; le
//! moteur ne fait que les présenter à un [`TicketVerifier`] et refuser sans
//! son accord.
//!
//! Un ticket est opaque, ni `Clone` ni `Copy`, et consommé par l'appel qui
//! le présente : le moteur ne peut pas le présenter deux fois.
//! [`MemTickets`] simule les émetteurs pour les tests : usage unique, durée
//! de vie, action ou entrée liée.

use alloc::vec::Vec;
use core::fmt;

use obsidienne_format::EntryId;
use obsidienne_format::crypto::digest::ct_eq;

use crate::binding::Requester;
use crate::clock::Instant;

/// Durée de vie d'un ticket de réauthentification (X3) : 30 s.
pub const REAUTH_TTL_MS: u64 = 30_000;
/// Durée de vie d'un ticket de consentement (D4) : 30 s.
pub const CONSENT_TTL_MS: u64 = 30_000;

/// Action qui expose ou détruit, et que l'utilisateur vient d'autoriser.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    /// Révéler le corps de cette entrée.
    Reveal(EntryId),
    /// Supprimer cette entrée.
    Delete(EntryId),
    /// Remplacer les liens de cette entrée.
    Bind(EntryId),
    /// Changer les réglages du coffre (inactivité, presse-papiers).
    Configure,
}

macro_rules! opaque_ticket {
    ($(#[$doc:meta])* $name:ident, $shown:literal) => {
        $(#[$doc])*
        pub struct $name([u8; 32]);

        impl $name {
            /// Ticket reçu de l'émetteur.
            #[must_use]
            pub const fn from_bytes(bytes: [u8; 32]) -> Self {
                Self(bytes)
            }

            /// Octets du ticket, pour le vérificateur.
            #[must_use]
            pub const fn bytes(&self) -> &[u8; 32] {
                &self.0
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str($shown)
            }
        }
    };
}

opaque_ticket!(
    /// Ticket de réauthentification : 32 octets opaques.
    ReauthTicket,
    "ReauthTicket(…)"
);
opaque_ticket!(
    /// Ticket de consentement : 32 octets opaques.
    ConsentTicket,
    "ConsentTicket(…)"
);

/// Le ticket est refusé. Le moteur ne distingue pas les raisons vers
/// l'extérieur ; elles servent aux tests et au journal du vérificateur.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TicketError {
    /// Jamais émis, déjà présenté, ou d'une autre sorte.
    Unknown,
    /// Émis il y a trop longtemps.
    Expired,
    /// Émis pour une autre action.
    WrongAction,
    /// Émis pour une autre entrée.
    WrongEntry,
}

/// Celui qui sait si un ticket vaut : le compositeur et `accountd` sur
/// Silex.
pub trait TicketVerifier {
    /// Vérifie et **consomme** un ticket de consentement pour la remise de
    /// `entry` à l'instant `now` ; rend le demandeur que le compositeur a
    /// constaté (identité de la surface au focus, origine annoncée).
    ///
    /// # Errors
    /// [`TicketError`] ; un ticket refusé est consommé aussi.
    fn consent(
        &mut self,
        ticket: &ConsentTicket,
        entry: &EntryId,
        now: Instant,
    ) -> Result<Requester, TicketError>;

    /// Vérifie et **consomme** `ticket` pour `action` à l'instant `now`.
    ///
    /// # Errors
    /// [`TicketError`] ; un ticket refusé est consommé aussi.
    fn reauth(
        &mut self,
        ticket: &ReauthTicket,
        action: &Action,
        now: Instant,
    ) -> Result<(), TicketError>;
}

/// Un vérificateur emprunté est un vérificateur.
impl<T: TicketVerifier + ?Sized> TicketVerifier for &mut T {
    fn consent(
        &mut self,
        ticket: &ConsentTicket,
        entry: &EntryId,
        now: Instant,
    ) -> Result<Requester, TicketError> {
        (**self).consent(ticket, entry, now)
    }

    fn reauth(
        &mut self,
        ticket: &ReauthTicket,
        action: &Action,
        now: Instant,
    ) -> Result<(), TicketError> {
        (**self).reauth(ticket, action, now)
    }
}

/// Ce pour quoi un ticket simulé a été émis.
#[derive(Debug)]
enum Purpose {
    Reauth(Action),
    Consent(Requester, EntryId),
}

/// Émetteurs et vérificateur simulés. Les tickets sont numérotés : ce n'est
/// pas un émetteur réel, dont les tickets seraient imprévisibles.
#[derive(Debug, Default)]
pub struct MemTickets {
    issued: Vec<([u8; 32], Purpose, Instant)>,
    serial: u64,
}

impl MemTickets {
    /// Émetteur sans ticket en cours.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn push(&mut self, purpose: Purpose, now: Instant) -> [u8; 32] {
        self.serial = self.serial.saturating_add(1);
        let mut bytes = [0xa5u8; 32];
        for (b, s) in bytes.iter_mut().zip(self.serial.to_le_bytes()) {
            *b = s;
        }
        self.issued.push((bytes, purpose, now));
        bytes
    }

    /// Émet à l'instant `now` un ticket de réauthentification pour `action`.
    pub fn issue(&mut self, action: Action, now: Instant) -> ReauthTicket {
        ReauthTicket(self.push(Purpose::Reauth(action), now))
    }

    /// Émet à l'instant `now` un ticket de consentement : l'utilisateur
    /// accepte de remettre `entry` à `who`.
    pub fn issue_consent(&mut self, who: Requester, entry: EntryId, now: Instant) -> ConsentTicket {
        ConsentTicket(self.push(Purpose::Consent(who, entry), now))
    }

    /// Retire le ticket de ces octets, s'il a été émis et pas encore
    /// présenté.
    fn take(&mut self, bytes: &[u8; 32]) -> Result<(Purpose, Instant), TicketError> {
        let found = self
            .issued
            .iter()
            .position(|(issued, _, _)| ct_eq(issued, bytes))
            .ok_or(TicketError::Unknown)?;
        let (_, purpose, at) = self.issued.swap_remove(found);
        Ok((purpose, at))
    }
}

impl TicketVerifier for MemTickets {
    fn consent(
        &mut self,
        ticket: &ConsentTicket,
        entry: &EntryId,
        now: Instant,
    ) -> Result<Requester, TicketError> {
        let (purpose, issued) = self.take(ticket.bytes())?;
        let Purpose::Consent(who, bound) = purpose else {
            return Err(TicketError::Unknown);
        };
        if now.since(issued) > CONSENT_TTL_MS {
            return Err(TicketError::Expired);
        }
        if bound != *entry {
            return Err(TicketError::WrongEntry);
        }
        Ok(who)
    }

    fn reauth(
        &mut self,
        ticket: &ReauthTicket,
        action: &Action,
        now: Instant,
    ) -> Result<(), TicketError> {
        let (purpose, issued) = self.take(ticket.bytes())?;
        let Purpose::Reauth(bound) = purpose else {
            return Err(TicketError::Unknown);
        };
        if now.since(issued) > REAUTH_TTL_MS {
            return Err(TicketError::Expired);
        }
        if bound != *action {
            return Err(TicketError::WrongAction);
        }
        Ok(())
    }
}
