//! Automate du coffre (conception §4.1) : [`Locked`] ne tient aucune clé,
//! [`Open`] tient la clé du coffre, ses clés dérivées et le catalogue
//! déchiffré, et les efface en redevenant [`Locked`].
//!
//! Ordre de l'ouverture : `head` lu sous sa borne, comparé à l'état
//! anti-retour rangé (format §7), puis ouvert par la clé ; le compteur n'est
//! avancé qu'**après** l'authentification, pour que celui qui écrit dans le
//! dossier ne puisse pas le pousser avec un `head` forgé. Le coffre ouvert,
//! les restes d'écritures coupées sont effacés, au mieux : un dossier trop
//! peuplé ou un effacement refusé ne ferment pas le coffre.
//!
//! Ordre d'une écriture (format §8) : le nouveau fichier d'entrée et
//! `head.new` écrits puis synchronisés, `head.new` renommé sur `head`, le
//! renommage synchronisé, et alors seulement l'état rangé au compteur. Un
//! compteur en avance sur le disque fermerait le coffre (`Rollback`) ; en
//! retard, il est rattrapé à l'écriture ou à l'ouverture suivante.

use alloc::vec::Vec;
use core::fmt;

use obsidienne_format::crypto::{CryptoError, Key32, RandomSource};
use obsidienne_format::head::{self, OpenedHead};
use obsidienne_format::{
    Catalogue, FormatError, Record, RollbackRecord, Settings, check_rollback, keys, limits,
};

use crate::clock::Instant;
use crate::counter::{Counter, CounterError};
use crate::store::{FileName, Store, StoreError};
use crate::ticket::{Action, ReauthTicket, TicketVerifier};

/// Ce qui manque à une écriture dont le `head` est pourtant en place.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unsettled {
    /// Le renommage n'a pas pu être synchronisé : une panne peut encore
    /// rendre l'ancienne génération.
    NotDurable,
    /// Le compteur anti-retour n'a pas rangé le nouvel état : il sera
    /// rattrapé à l'écriture ou à l'ouverture suivante.
    CounterBehind,
}

/// Refus du moteur. Aucune variante ne porte de secret.
///
/// Une écriture refusée par `Format`, `Store` ou `Counter` n'a rien changé :
/// le dossier garde l'ancienne génération, le moteur aussi. Seul
/// [`VaultError::Unsettled`] signale un changement **en place** auquel il
/// manque une garantie ; le moteur reflète alors le nouvel état.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VaultError {
    /// Création dans un dossier qui a déjà un `head`.
    AlreadyExists,
    /// Création alors que le compteur garde l'état d'un autre coffre : le
    /// coffre neuf (génération 1) serait refusé comme retour arrière. À
    /// `accountd` de remettre le compteur à vide, sur une action explicite.
    StaleCounter,
    /// Aucune entrée ne porte cet identifiant.
    NoEntry,
    /// L'action exige un ticket de réauthentification valide pour elle
    /// (jamais émis, déjà présenté, expiré ou émis pour une autre action).
    ReauthRequired,
    /// Le coffre est verrouillé (ou vient de l'être pour inactivité).
    Locked,
    /// Le coffre est déjà ouvert.
    AlreadyOpen,
    /// La remise exige un ticket de consentement valide pour cette entrée
    /// (jamais émis, déjà présenté, expiré ou émis pour une autre entrée).
    BadTicket,
    /// L'entrée n'est pas liée au demandeur que le ticket atteste.
    NotBound,
    /// Un lien vise une identité locale (`local.…`) : elle n'est signée par
    /// personne, tout programme fabriqué sur la machine peut la porter.
    LocalTarget,
    /// Le changement est en place, mais il lui manque une garantie.
    Unsettled(Unsettled),
    /// Le format a refusé : mauvaise clé (`Authentication`), retour arrière
    /// (`Rollback`, `Forked`, `CounterMissing`), fichier invalide.
    Format(FormatError),
    /// Le stockage a refusé.
    Store(StoreError),
    /// Le compteur anti-retour a refusé.
    Counter(CounterError),
}

impl From<FormatError> for VaultError {
    fn from(e: FormatError) -> Self {
        Self::Format(e)
    }
}

impl From<CryptoError> for VaultError {
    fn from(e: CryptoError) -> Self {
        Self::Format(e.into())
    }
}

impl From<StoreError> for VaultError {
    fn from(e: StoreError) -> Self {
        Self::Store(e)
    }
}

impl From<CounterError> for VaultError {
    fn from(e: CounterError) -> Self {
        Self::Counter(e)
    }
}

impl fmt::Display for VaultError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AlreadyExists => f.write_str("un coffre existe déjà"),
            Self::StaleCounter => f.write_str("le compteur garde la trace d'un autre coffre"),
            Self::NoEntry => f.write_str("entrée inconnue"),
            Self::ReauthRequired => f.write_str("réauthentification exigée"),
            Self::Locked => f.write_str("coffre verrouillé"),
            Self::AlreadyOpen => f.write_str("le coffre est déjà ouvert"),
            Self::BadTicket => f.write_str("ticket de consentement refusé"),
            Self::NotBound => f.write_str("entrée non liée au demandeur"),
            Self::LocalTarget => {
                f.write_str("une identité locale ne peut pas être la cible d'un lien")
            }
            Self::Unsettled(Unsettled::NotDurable) => {
                f.write_str("changement en place, pas encore durable")
            }
            Self::Unsettled(Unsettled::CounterBehind) => {
                f.write_str("changement en place, compteur anti-retour en retard")
            }
            Self::Format(e) => write!(f, "format : {e}"),
            Self::Store(e) => write!(f, "stockage : {e}"),
            Self::Counter(e) => e.fmt(f),
        }
    }
}

impl core::error::Error for VaultError {}

/// Coffre verrouillé : le dossier, le compteur et le vérificateur de
/// tickets, aucune clé.
#[derive(Debug)]
pub struct Locked<S: Store, C: Counter, T: TicketVerifier> {
    store: S,
    counter: C,
    tickets: T,
}

/// Coffre ouvert. Le rendre à [`Open::lock`], ou le lâcher, efface ses clés
/// et son catalogue.
pub struct Open<S: Store, C: Counter, T: TicketVerifier> {
    pub(crate) store: S,
    counter: C,
    tickets: T,
    pub(crate) head: OpenedHead,
    /// État anti-retour du `head` en place.
    anchor: RollbackRecord,
}

/// Noms que l'ouverture accepte d'examiner pour ramasser les restes : deux
/// fois le plafond d'entrées, `head` et `head.new`. Au-delà, le dossier est
/// laissé tel quel.
pub const MAX_NAMES: usize = 2 * limits::MAX_ENTRIES + 2;

/// Écrit un fichier neuf ; un fichier du même nom ne peut être que le reste
/// d'une écriture coupée (personne ne le cite) : il est remplacé.
fn write_over<S: Store>(store: &mut S, name: &FileName, bytes: &[u8]) -> Result<(), StoreError> {
    match store.write_new(name, bytes) {
        Err(StoreError::Exists) => {
            store.remove(name)?;
            store.write_new(name, bytes)
        }
        other => other,
    }
}

/// Écrit `head.new`, synchronise tout ce qui précède, et le renomme sur
/// `head`. Reste à synchroniser le renommage.
fn stage_head<S: Store>(store: &mut S, bytes: &[u8]) -> Result<(), StoreError> {
    write_over(store, &FileName::HeadNew, bytes)?;
    store.sync()?;
    store.replace(&FileName::HeadNew, &FileName::Head)
}

/// Efface ce que le catalogue ne cite pas : `head.new` et les fichiers
/// d'entrée orphelins, restes d'écritures coupées (format §8).
fn sweep<S: Store>(store: &mut S, records: &[Record]) {
    let mut names = Vec::new();
    if store.list(&mut names, MAX_NAMES).is_err() {
        return;
    }
    for name in names {
        let cited = match name {
            FileName::Head => true,
            FileName::HeadNew => false,
            FileName::Entry { id, version } => records
                .binary_search_by(|r| r.id.cmp(&id))
                .is_ok_and(|at| records.get(at).is_some_and(|r| r.version == version)),
        };
        if !cited {
            // Au mieux : un reste qui résiste attendra l'ouverture suivante.
            let _ = store.remove(&name);
        }
    }
}

impl<S: Store, C: Counter, T: TicketVerifier> Locked<S, C, T> {
    /// Coffre verrouillé sur ce dossier, ce compteur et ce vérificateur.
    pub fn new(store: S, counter: C, tickets: T) -> Self {
        Self {
            store,
            counter,
            tickets,
        }
    }

    /// Rend le dossier, le compteur et le vérificateur.
    pub fn into_parts(self) -> (S, C, T) {
        (self.store, self.counter, self.tickets)
    }

    /// Le dossier.
    pub fn store(&self) -> &S {
        &self.store
    }

    /// Le compteur.
    pub fn counter(&self) -> &C {
        &self.counter
    }

    /// Crée un coffre vide (génération 1, réglages par défaut) et le rend
    /// ouvert. `vault_uuid` et la clé du coffre sont tirés de `rng`.
    ///
    /// # Errors
    /// [`VaultError::AlreadyExists`] si le dossier a un `head` ;
    /// [`VaultError::StaleCounter`] si le compteur n'est pas vide ; le
    /// refus de l'aléa, du stockage ou du compteur. Avant le renommage, le
    /// dossier n'a pas de coffre et la création peut être reprise.
    pub fn create(
        mut store: S,
        mut counter: C,
        tickets: T,
        vsk: Key32,
        rng: &mut dyn RandomSource,
    ) -> Result<Open<S, C, T>, VaultError> {
        match store.read(&FileName::Head, 0) {
            Err(StoreError::NotFound) => {}
            Err(StoreError::Io) => return Err(StoreError::Io.into()),
            Ok(_) | Err(_) => return Err(VaultError::AlreadyExists),
        }
        if counter.load()?.is_some() {
            return Err(VaultError::StaleCounter);
        }
        let created = head::create(&vsk, None, rng)?;
        let keys = keys::derive(&created.vk, &created.header.vault_uuid)?;
        let catalogue = Catalogue {
            settings: Settings::DEFAULT,
            records: Vec::new(),
        };
        let bytes = head::seal(
            &created.header,
            &created.wraps,
            &keys.catalogue,
            &catalogue,
            rng,
        )?;
        let anchor = check_rollback(None, &bytes)?;
        stage_head(&mut store, &bytes)?;
        store.sync()?;
        counter.store(&anchor)?;
        Ok(Open {
            store,
            counter,
            tickets,
            head: OpenedHead {
                header: created.header,
                wraps: created.wraps,
                vk: created.vk,
                keys,
                catalogue,
            },
            anchor,
        })
    }

    /// Ouvre le coffre avec la clé de session (et la phrase d'un coffre
    /// renforcé). `vsk` est effacée au retour, ouverture réussie ou non.
    ///
    /// # Errors
    /// Le coffre verrouillé, intact, et le refus : `Format(Authentication)`
    /// pour une mauvaise clé ou phrase, `Format(Rollback)`,
    /// `Format(Forked)` ou `Format(CounterMissing)` pour un `head` que le
    /// compteur ne reconnaît pas, `Store(NotFound)` sans coffre.
    pub fn open(
        mut self,
        vsk: Key32,
        passphrase: Option<&[u8]>,
    ) -> Result<Open<S, C, T>, (Self, VaultError)> {
        match self.unlock(&vsk, passphrase) {
            Ok((head, anchor)) => Ok(Open {
                store: self.store,
                counter: self.counter,
                tickets: self.tickets,
                head,
                anchor,
            }),
            Err(error) => Err((self, error)),
        }
    }

    fn unlock(
        &mut self,
        vsk: &Key32,
        passphrase: Option<&[u8]>,
    ) -> Result<(OpenedHead, RollbackRecord), VaultError> {
        let bytes = self.store.read(&FileName::Head, limits::MAX_HEAD_FILE)?;
        let stored = self.counter.load()?;
        let anchor = check_rollback(stored.as_ref(), &bytes)?;
        let head = head::open(&bytes, vsk, passphrase)?;
        if stored.as_ref() != Some(&anchor) {
            self.counter.store(&anchor)?;
        }
        sweep(&mut self.store, &head.catalogue.records);
        Ok((head, anchor))
    }
}

impl<S: Store, C: Counter, T: TicketVerifier> Open<S, C, T> {
    /// Verrouille : la clé du coffre, ses clés dérivées et le catalogue sont
    /// effacés.
    pub fn lock(self) -> Locked<S, C, T> {
        Locked {
            store: self.store,
            counter: self.counter,
            tickets: self.tickets,
        }
    }

    /// Le dossier.
    pub fn store(&self) -> &S {
        &self.store
    }

    /// Le compteur.
    pub fn counter(&self) -> &C {
        &self.counter
    }

    /// Le vérificateur de tickets, que l'appelant garde le droit de
    /// manier (c'est le sien).
    pub fn tickets_mut(&mut self) -> &mut T {
        &mut self.tickets
    }

    /// Identifiant du coffre.
    pub fn vault_uuid(&self) -> &[u8; 16] {
        &self.head.header.vault_uuid
    }

    /// Génération du `head` en place.
    pub fn generation(&self) -> u64 {
        self.head.header.generation
    }

    /// Réglages du coffre.
    pub fn settings(&self) -> &Settings {
        &self.head.catalogue.settings
    }

    /// Nombre d'entrées.
    pub fn len(&self) -> usize {
        self.head.catalogue.records.len()
    }

    /// Vrai si le coffre n'a aucune entrée.
    pub fn is_empty(&self) -> bool {
        self.head.catalogue.records.is_empty()
    }

    /// Remplace les réglages du coffre (délai d'inactivité, presse-papiers
    /// permis ou non). Seul `head` est réécrit.
    ///
    /// # Errors
    /// [`VaultError::ReauthRequired`] sans ticket valide pour
    /// `Action::Configure` ; `Format(BadSettings)` pour un délai hors
    /// bornes, avant toute écriture ; les refus de l'écriture.
    pub fn configure(
        &mut self,
        auth: ReauthTicket,
        settings: Settings,
        now: Instant,
        rng: &mut dyn RandomSource,
    ) -> Result<(), VaultError> {
        self.reauth(auth, &Action::Configure, now)?;
        let mut catalogue = self.head.catalogue.clone();
        catalogue.settings = settings;
        self.commit(catalogue, None, None, rng)
    }

    /// Présente `auth` au vérificateur pour `action` ; tout refus est
    /// `ReauthRequired`, sans en dire la raison.
    pub(crate) fn reauth(
        &mut self,
        auth: ReauthTicket,
        action: &Action,
        now: Instant,
    ) -> Result<(), VaultError> {
        self.tickets
            .reauth(&auth, action, now)
            .map_err(|_| VaultError::ReauthRequired)
    }

    /// Écrit la génération suivante : `catalogue` remplace le catalogue en
    /// place, `added` est le fichier d'entrée qu'il cite de neuf,
    /// `obsolete` celui qu'il ne cite plus.
    ///
    /// Tout est préparé et vérifié en mémoire avant la première écriture.
    /// Jusqu'au renommage, un échec laisse l'ancienne génération dans le
    /// dossier comme dans le moteur ; après lui, le moteur adopte la
    /// nouvelle et un échec est [`VaultError::Unsettled`]. L'effacement du
    /// fichier obsolète est fait au mieux : un reste est ramassé à
    /// l'ouverture suivante.
    pub(crate) fn commit(
        &mut self,
        catalogue: Catalogue,
        added: Option<(FileName, &[u8])>,
        obsolete: Option<FileName>,
        rng: &mut dyn RandomSource,
    ) -> Result<(), VaultError> {
        let mut header = self.head.header.clone();
        header.generation = header
            .generation
            .checked_add(1)
            .ok_or(FormatError::BadGeneration)?;
        let bytes = head::seal(
            &header,
            &self.head.wraps,
            &self.head.keys.catalogue,
            &catalogue,
            rng,
        )?;
        let anchor = check_rollback(Some(&self.anchor), &bytes)?;
        if let Some((name, file)) = added {
            write_over(&mut self.store, &name, file)?;
        }
        stage_head(&mut self.store, &bytes)?;
        self.head.header = header;
        self.head.catalogue = catalogue;
        self.anchor = anchor;
        self.store
            .sync()
            .map_err(|_| VaultError::Unsettled(Unsettled::NotDurable))?;
        self.counter
            .store(&self.anchor)
            .map_err(|_| VaultError::Unsettled(Unsettled::CounterBehind))?;
        if let Some(name) = obsolete {
            // Au mieux : voir la documentation de la fonction.
            let _ = self.store.remove(&name);
        }
        Ok(())
    }
}

impl<S: Store, C: Counter, T: TicketVerifier> fmt::Debug for Open<S, C, T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Open")
            .field("generation", &self.generation())
            .field("entries", &self.len())
            .finish_non_exhaustive()
    }
}
