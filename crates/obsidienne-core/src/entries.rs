//! Entrées du coffre : créer, modifier, révéler, supprimer.
//!
//! Un fichier d'entrée n'est jamais réécrit : modifier une entrée écrit une
//! nouvelle version, sous une **nouvelle** clé d'entrée, puis un `head` qui
//! la cite ; l'ancien fichier est effacé ensuite (format §8). Révéler et
//! supprimer exigent un ticket de réauthentification (conception D7) ;
//! modifier une entrée ne change pas ses liens, qui décident à qui son
//! secret peut être remis.

use alloc::vec::Vec;
use core::mem;

use obsidienne_format::crypto::digest::sha256;
use obsidienne_format::crypto::{CryptoError, Key32, RandomSource, rng};
use obsidienne_format::{
    Budget, EntryBody, EntryId, FormatError, Kind, Link, Meta, Record, entry, limits,
};

use crate::binding;
use crate::clock::Instant;
use crate::counter::Counter;
use crate::store::{FileName, Store};
use crate::ticket::{Action, ReauthTicket, TicketVerifier};
use crate::vault::{Open, VaultError};

/// Entrée à créer (`id` absent) ou nouvelle version d'une entrée.
#[derive(Debug)]
pub struct EntryDraft {
    /// Entrée à modifier ; `None` pour en créer une.
    pub id: Option<EntryId>,
    /// Genre.
    pub kind: Kind,
    /// Titre, identifiant, liens, étiquettes. Liens et étiquettes sont
    /// triés et dédoublonnés par le moteur.
    pub meta: Meta,
    /// Secrets.
    pub body: EntryBody,
}

fn file_of(record: &Record) -> FileName {
    FileName::Entry {
        id: record.id,
        version: record.version,
    }
}

impl<S: Store, C: Counter, T: TicketVerifier> Open<S, C, T> {
    /// Enregistrements du catalogue, par identifiant croissant : tout sauf
    /// les secrets.
    pub fn records(&self) -> &[Record] {
        &self.head.catalogue.records
    }

    /// Place de `id` dans le catalogue : `Ok` s'il y est, `Err` avec le
    /// point d'insertion sinon.
    fn search(&self, id: &EntryId) -> Result<usize, usize> {
        self.records().binary_search_by(|r| r.id.cmp(id))
    }

    fn position(&self, id: &EntryId) -> Result<usize, VaultError> {
        self.search(id).map_err(|_| VaultError::NoEntry)
    }

    /// Crée une entrée (version 1, identifiant tiré de `rng`) ou en écrit
    /// la version suivante, sous une clé d'entrée neuve. `utc` est l'heure
    /// en secondes depuis 1970, pour les dates de l'enregistrement.
    ///
    /// # Errors
    /// [`VaultError::NoEntry`] si `id` n'existe pas ;
    /// [`VaultError::LocalTarget`] si un lien vise une identité locale ;
    /// [`VaultError::ReauthRequired`] si le brouillon change les liens d'une
    /// entrée existante ; toute règle du format violée, avant toute
    /// écriture ; les refus de l'écriture (voir [`VaultError`]).
    pub fn upsert(
        &mut self,
        draft: EntryDraft,
        utc: u64,
        rng: &mut dyn RandomSource,
    ) -> Result<EntryId, VaultError> {
        let EntryDraft {
            id,
            kind,
            mut meta,
            body,
        } = draft;
        meta.links.sort();
        meta.links.dedup();
        meta.tags.sort();
        meta.tags.dedup();
        if meta.links.iter().any(binding::is_local) {
            return Err(VaultError::LocalTarget);
        }
        entry::check_kind(kind, &body)?;
        // Place dans le catalogue : `Ok` pour une entrée à remplacer, `Err`
        // pour le point d'insertion d'une entrée neuve.
        let (id, version, created, place) = if let Some(id) = id {
            let at = self.position(&id)?;
            let old = self.records().get(at).ok_or(VaultError::NoEntry)?;
            if old.meta.links != meta.links {
                return Err(VaultError::ReauthRequired);
            }
            let version = old.version.checked_add(1).ok_or(FormatError::BadVersion)?;
            (id, version, old.created, Ok(at))
        } else {
            let mut id = [0u8; 16];
            rng::fill_checked(rng, &mut id)?;
            match self.search(&id) {
                // Un identifiant déjà pris : la source d'aléa est défaillante.
                Ok(_) => return Err(CryptoError::Random.into()),
                Err(at) => (id, 1, utc, Err(at)),
            }
        };
        let uuid = self.head.header.vault_uuid;
        let ek = Key32::random(rng)?;
        let file = entry::seal_entry(&uuid, &id, version, &ek, &body, rng)?;
        let (ek_nonce, ek_sealed) =
            entry::wrap_entry_key(&self.head.keys.wrap, &uuid, &id, version, &ek, rng)?;
        let record = Record {
            id,
            version,
            digest: sha256(&file),
            ek_nonce,
            ek_sealed,
            kind,
            created,
            modified: utc.max(created),
            meta,
        };
        let name = file_of(&record);
        let mut catalogue = self.head.catalogue.clone();
        let obsolete = match place {
            Ok(at) => {
                let slot = catalogue.records.get_mut(at).ok_or(VaultError::NoEntry)?;
                Some(file_of(&mem::replace(slot, record)))
            }
            Err(at) => {
                catalogue.records.insert(at, record);
                None
            }
        };
        self.commit(catalogue, Some((name, &file)), obsolete, rng)?;
        Ok(id)
    }

    /// Supprime une entrée : son enregistrement quitte le catalogue, puis
    /// son fichier est effacé.
    ///
    /// # Errors
    /// [`VaultError::ReauthRequired`] sans ticket valide pour
    /// `Action::Delete(id)` ; [`VaultError::NoEntry`] ; les refus de
    /// l'écriture.
    pub fn delete(
        &mut self,
        auth: ReauthTicket,
        id: EntryId,
        now: Instant,
        rng: &mut dyn RandomSource,
    ) -> Result<(), VaultError> {
        self.reauth(auth, &Action::Delete(id), now)?;
        let at = self.position(&id)?;
        let mut catalogue = self.head.catalogue.clone();
        let obsolete = file_of(&catalogue.records.remove(at));
        self.commit(catalogue, None, Some(obsolete), rng)
    }

    /// Révèle le corps d'une entrée. Le corps rendu s'efface à sa
    /// libération.
    ///
    /// # Errors
    /// [`VaultError::ReauthRequired`] sans ticket valide pour
    /// `Action::Reveal(id)` ; [`VaultError::NoEntry`] ; le refus du
    /// stockage ou du format (fichier absent, échangé, altéré).
    pub fn reveal(
        &mut self,
        auth: ReauthTicket,
        id: EntryId,
        now: Instant,
    ) -> Result<EntryBody, VaultError> {
        self.reauth(auth, &Action::Reveal(id), now)?;
        self.body(&id)
    }

    /// Remplace les liens d'une entrée : une action de gestion, jamais
    /// faite depuis l'application liée. Seul `head` est réécrit ; le
    /// fichier de l'entrée et sa version ne changent pas.
    ///
    /// # Errors
    /// [`VaultError::ReauthRequired`] sans ticket valide pour
    /// `Action::Bind(id)` ; [`VaultError::LocalTarget`] ;
    /// [`VaultError::NoEntry`] ; toute règle du format violée, avant toute
    /// écriture ; les refus de l'écriture.
    pub fn bind(
        &mut self,
        auth: ReauthTicket,
        id: EntryId,
        mut links: Vec<Link>,
        now: Instant,
        utc: u64,
        rng: &mut dyn RandomSource,
    ) -> Result<(), VaultError> {
        self.reauth(auth, &Action::Bind(id), now)?;
        links.sort();
        links.dedup();
        if links.iter().any(binding::is_local) {
            return Err(VaultError::LocalTarget);
        }
        let at = self.position(&id)?;
        let mut catalogue = self.head.catalogue.clone();
        let record = catalogue.records.get_mut(at).ok_or(VaultError::NoEntry)?;
        record.meta.links = links;
        // Comme `upsert` : la date suit l'horloge, sans passer sous la création.
        record.modified = utc.max(record.created);
        self.commit(catalogue, None, None, rng)
    }

    /// Enregistrement de cette entrée.
    pub(crate) fn record(&self, id: &EntryId) -> Result<&Record, VaultError> {
        let at = self.position(id)?;
        self.records().get(at).ok_or(VaultError::NoEntry)
    }

    /// Lit et déchiffre le corps de cette entrée. Le corps rendu s'efface
    /// à sa libération.
    pub(crate) fn body(&mut self, id: &EntryId) -> Result<EntryBody, VaultError> {
        let record = self.record(id)?;
        let file = self.store.read(&file_of(record), limits::MAX_ENTRY_FILE)?;
        let body = entry::open_entry(
            &file,
            &self.head.header.vault_uuid,
            record,
            &self.head.keys.wrap,
            &mut Budget::new(),
        )?;
        Ok(body)
    }
}
