//! Tickets (conception D7, exigence X3) : la preuve, émise hors du moteur,
//! que l'utilisateur vient de s'authentifier pour **une** action. Sur
//! Silex, `accountd` émet et vérifie les tickets de réauthentification ; le
//! moteur ne fait que les présenter à un [`TicketVerifier`] et refuser sans
//! son accord.
//!
//! Un ticket est opaque, ni `Clone` ni `Copy`, et consommé par l'appel qui
//! le présente : le moteur ne peut pas le présenter deux fois.
//! [`MemTickets`] simule l'émetteur pour les tests : usage unique, durée de
//! vie, action liée.

use alloc::vec::Vec;
use core::fmt;

use obsidienne_format::EntryId;
use obsidienne_format::crypto::digest::ct_eq;

use crate::clock::Instant;

/// Durée de vie d'un ticket de réauthentification (X3) : 30 s.
pub const REAUTH_TTL_MS: u64 = 30_000;

/// Action qui expose ou détruit, et que l'utilisateur vient d'autoriser.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    /// Révéler le corps de cette entrée.
    Reveal(EntryId),
    /// Supprimer cette entrée.
    Delete(EntryId),
}

/// Ticket de réauthentification : 32 octets opaques.
pub struct ReauthTicket([u8; 32]);

impl ReauthTicket {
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

impl fmt::Debug for ReauthTicket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ReauthTicket(…)")
    }
}

/// Le ticket est refusé. Le moteur ne distingue pas les raisons vers
/// l'extérieur ; elles servent aux tests et au journal du vérificateur.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TicketError {
    /// Jamais émis, ou déjà présenté.
    Unknown,
    /// Émis il y a trop longtemps.
    Expired,
    /// Émis pour une autre action.
    WrongAction,
}

/// Celui qui sait si un ticket vaut pour une action : `accountd` sur Silex.
pub trait TicketVerifier {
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
    fn reauth(
        &mut self,
        ticket: &ReauthTicket,
        action: &Action,
        now: Instant,
    ) -> Result<(), TicketError> {
        (**self).reauth(ticket, action, now)
    }
}

/// Émetteur et vérificateur simulés. Les tickets sont numérotés : ce n'est
/// pas un émetteur réel, dont les tickets seraient imprévisibles.
#[derive(Debug, Default)]
pub struct MemTickets {
    issued: Vec<([u8; 32], Action, Instant)>,
    serial: u64,
}

impl MemTickets {
    /// Émetteur sans ticket en cours.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Émet à l'instant `now` un ticket pour `action`.
    pub fn issue(&mut self, action: Action, now: Instant) -> ReauthTicket {
        self.serial = self.serial.saturating_add(1);
        let mut bytes = [0xa5u8; 32];
        for (b, s) in bytes.iter_mut().zip(self.serial.to_le_bytes()) {
            *b = s;
        }
        self.issued.push((bytes, action, now));
        ReauthTicket(bytes)
    }
}

impl TicketVerifier for MemTickets {
    fn reauth(
        &mut self,
        ticket: &ReauthTicket,
        action: &Action,
        now: Instant,
    ) -> Result<(), TicketError> {
        let found = self
            .issued
            .iter()
            .position(|(bytes, _, _)| ct_eq(bytes, ticket.bytes()))
            .ok_or(TicketError::Unknown)?;
        let (_, bound, issued) = self.issued.swap_remove(found);
        if now.since(issued) > REAUTH_TTL_MS {
            return Err(TicketError::Expired);
        }
        if bound != *action {
            return Err(TicketError::WrongAction);
        }
        Ok(())
    }
}
