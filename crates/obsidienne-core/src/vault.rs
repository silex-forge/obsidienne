//! Automate du coffre (conception §4.1) : [`Locked`] ne tient aucune clé,
//! [`Open`] tient la clé du coffre, ses clés dérivées et le catalogue
//! déchiffré, et les efface en redevenant [`Locked`].
//!
//! Ordre de l'ouverture : `head` lu sous sa borne, comparé à l'état
//! anti-retour rangé (format §7), puis ouvert par la clé ; le compteur n'est
//! avancé qu'**après** l'authentification, pour que celui qui écrit dans le
//! dossier ne puisse pas le pousser avec un `head` forgé.
//!
//! Ordre de la mise en place d'un `head` (format §8) : `head.new` écrit et
//! synchronisé, renommé sur `head`, le renommage synchronisé, et alors
//! seulement l'état rangé au compteur. Un compteur en avance sur le disque
//! fermerait le coffre (`Rollback`) ; en retard, il est rattrapé à
//! l'ouverture suivante.

use alloc::vec::Vec;
use core::fmt;

use obsidienne_format::head::{self, OpenedHead};
use obsidienne_format::{Catalogue, FormatError, Settings, check_rollback, keys, limits};
use onyx_crypto::{Key32, RandomSource};

use crate::counter::{Counter, CounterError};
use crate::store::{FileName, Store, StoreError};

/// Refus du moteur. Aucune variante ne porte de secret.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VaultError {
    /// Création dans un dossier qui a déjà un `head`.
    AlreadyExists,
    /// Création alors que le compteur garde l'état d'un autre coffre : le
    /// coffre neuf (génération 1) serait refusé comme retour arrière. À
    /// `accountd` de remettre le compteur à vide, sur une action explicite.
    StaleCounter,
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
            Self::Format(e) => write!(f, "format : {e}"),
            Self::Store(e) => write!(f, "stockage : {e}"),
            Self::Counter(e) => e.fmt(f),
        }
    }
}

impl core::error::Error for VaultError {}

/// Coffre verrouillé : le dossier et le compteur, aucune clé.
#[derive(Debug)]
pub struct Locked<S: Store, C: Counter> {
    store: S,
    counter: C,
}

/// Coffre ouvert. Le rendre à [`Open::lock`], ou le lâcher, efface ses clés
/// et son catalogue.
pub struct Open<S: Store, C: Counter> {
    store: S,
    counter: C,
    head: OpenedHead,
}

/// Met `bytes` en place comme `head` : `head.new` (un reste d'une écriture
/// coupée est d'abord effacé), synchronisation, renommage, synchronisation.
fn install_head<S: Store>(store: &mut S, bytes: &[u8]) -> Result<(), StoreError> {
    match store.write_new(&FileName::HeadNew, bytes) {
        Err(StoreError::Exists) => {
            store.remove(&FileName::HeadNew)?;
            store.write_new(&FileName::HeadNew, bytes)?;
        }
        other => other?,
    }
    store.sync()?;
    store.replace(&FileName::HeadNew, &FileName::Head)?;
    store.sync()
}

impl<S: Store, C: Counter> Locked<S, C> {
    /// Coffre verrouillé sur ce dossier et ce compteur.
    pub fn new(store: S, counter: C) -> Self {
        Self { store, counter }
    }

    /// Rend le dossier et le compteur.
    pub fn into_parts(self) -> (S, C) {
        (self.store, self.counter)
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
        vsk: Key32,
        rng: &mut dyn RandomSource,
    ) -> Result<Open<S, C>, VaultError> {
        match store.read(&FileName::Head, 0) {
            Err(StoreError::NotFound) => {}
            Err(StoreError::Io) => return Err(StoreError::Io.into()),
            Ok(_) | Err(_) => return Err(VaultError::AlreadyExists),
        }
        if counter.load()?.is_some() {
            return Err(VaultError::StaleCounter);
        }
        let created = head::create(&vsk, None, rng)?;
        let keys =
            keys::derive(&created.vk, &created.header.vault_uuid).map_err(FormatError::from)?;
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
        install_head(&mut store, &bytes)?;
        counter.store(&check_rollback(None, &bytes)?)?;
        Ok(Open {
            store,
            counter,
            head: OpenedHead {
                header: created.header,
                wraps: created.wraps,
                vk: created.vk,
                keys,
                catalogue,
            },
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
    ) -> Result<Open<S, C>, (Self, VaultError)> {
        match self.unlock(&vsk, passphrase) {
            Ok(head) => Ok(Open {
                store: self.store,
                counter: self.counter,
                head,
            }),
            Err(error) => Err((self, error)),
        }
    }

    fn unlock(&mut self, vsk: &Key32, passphrase: Option<&[u8]>) -> Result<OpenedHead, VaultError> {
        let bytes = self.store.read(&FileName::Head, limits::MAX_HEAD_FILE)?;
        let stored = self.counter.load()?;
        let record = check_rollback(stored.as_ref(), &bytes)?;
        let head = head::open(&bytes, vsk, passphrase)?;
        if stored.as_ref() != Some(&record) {
            self.counter.store(&record)?;
        }
        Ok(head)
    }
}

impl<S: Store, C: Counter> Open<S, C> {
    /// Verrouille : la clé du coffre, ses clés dérivées et le catalogue sont
    /// effacés.
    pub fn lock(self) -> Locked<S, C> {
        Locked {
            store: self.store,
            counter: self.counter,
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
}

impl<S: Store, C: Counter> fmt::Debug for Open<S, C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Open")
            .field("generation", &self.generation())
            .field("entries", &self.len())
            .finish_non_exhaustive()
    }
}
