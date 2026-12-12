//! Remise d'un secret (conception D1, D3, D4) : la seule voie par laquelle
//! une application reçoit quelque chose du coffre.
//!
//! [`Open::candidates`] ne rend que ce que la fenêtre de consentement
//! affiche — titre et identifiant de connexion — et seulement pour les
//! entrées liées au demandeur. [`Open::release`] exige un ticket de
//! consentement valide pour **cette** entrée ; le demandeur est celui que le
//! ticket atteste, jamais un argument de l'appel, et le secret ne part que
//! si l'entrée lui est liée. Seuls les champs demandés sortent : le reste du
//! corps déchiffré est effacé avant le retour.

use alloc::vec::Vec;

use obsidienne_format::crypto::SecretBytes;
use obsidienne_format::{EntryId, Text};

use crate::binding::{self, Requester};
use crate::clock::Instant;
use crate::counter::Counter;
use crate::store::Store;
use crate::ticket::{ConsentTicket, TicketVerifier};
use crate::vault::{Open, VaultError};

/// Ce que la fenêtre de consentement montre d'une entrée.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Candidate {
    /// Identifiant de l'entrée, pour la demande de remise.
    pub id: EntryId,
    /// Titre.
    pub title: Text,
    /// Identifiant de connexion, s'il y en a un.
    pub username: Option<Text>,
}

/// Champs demandés.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FieldSet {
    /// L'identifiant de connexion.
    pub username: bool,
    /// Le mot de passe.
    pub password: bool,
}

/// Ce qui est remis. S'efface à sa libération ; son `Debug` ne montre rien.
#[derive(Debug)]
pub struct SecretBundle {
    /// Identifiant de connexion, s'il a été demandé et existe.
    pub username: Option<Text>,
    /// Mot de passe, s'il a été demandé et existe.
    pub password: Option<SecretBytes>,
}

impl<S: Store, C: Counter, T: TicketVerifier> Open<S, C, T> {
    /// Entrées liées à ce demandeur : titre et identifiant seulement.
    pub fn candidates(&self, who: &Requester) -> Vec<Candidate> {
        self.records()
            .iter()
            .filter(|r| binding::matches(&r.meta.links, who))
            .map(|r| Candidate {
                id: r.id,
                title: r.meta.title.clone(),
                username: r.meta.username.clone(),
            })
            .collect()
    }

    /// Remet les champs demandés de `entry` au demandeur que `ticket`
    /// atteste.
    ///
    /// # Errors
    /// [`VaultError::BadTicket`] sans ticket valide pour cette entrée
    /// (jamais émis, déjà présenté, expiré, émis pour une autre entrée) ;
    /// [`VaultError::NoEntry`] ; [`VaultError::NotBound`] si l'entrée n'est
    /// pas liée au demandeur ; le refus du stockage ou du format.
    pub fn release(
        &mut self,
        ticket: ConsentTicket,
        entry: EntryId,
        fields: FieldSet,
        now: Instant,
    ) -> Result<SecretBundle, VaultError> {
        let who = self
            .tickets_mut()
            .consent(&ticket, &entry, now)
            .map_err(|_| VaultError::BadTicket)?;
        let record = self.record(&entry)?;
        if !binding::matches(&record.meta.links, &who) {
            return Err(VaultError::NotBound);
        }
        let username = record.meta.username.clone().filter(|_| fields.username);
        let mut body = self.body(&entry)?;
        let password = body.password.take().filter(|_| fields.password);
        Ok(SecretBundle { username, password })
    }
}
