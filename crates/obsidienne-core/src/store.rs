//! Stockage du dossier du coffre (format §8) : Ardoise sur Silex, des
//! fichiers sur l'hôte, la mémoire en test.
//!
//! Les noms sont **typés** : seuls `head`, `head.new` et les fichiers
//! d'entrée `e/<id>-<version>` existent, et un nom lu sur le disque est
//! analysé strictement ([`FileName::parse`]) ; aucun chemin libre ne passe.
//! Toute lecture est bornée par l'appelant : un fichier plus grand que ce
//! que le format permet est refusé sans être lu en entier, une liste de noms
//! plus longue que ce qu'il attend aussi.
//!
//! [`MemStore`] simule les pannes : coupure après la n-ième opération qui
//! modifie, puis état du disque après la panne selon ce qui avait été
//! synchronisé ([`Crash`]).

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use obsidienne_format::EntryId;
use obsidienne_format::entry::file_name;

/// Nom d'un fichier du dossier du coffre.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FileName {
    /// L'en-tête et le catalogue en place.
    Head,
    /// L'en-tête suivant, avant sa mise en place.
    HeadNew,
    /// Fichier d'entrée, immuable : une version d'une entrée.
    Entry {
        /// Identifiant de l'entrée.
        id: EntryId,
        /// Version, jamais nulle.
        version: u64,
    },
}

const HEAD: &str = "head";
const HEAD_NEW: &str = "head.new";

fn hex_digit(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => c.checked_sub(b'0'),
        b'a'..=b'f' => c.checked_sub(b'a' - 10),
        _ => None,
    }
}

fn parse_hex(text: &[u8], out: &mut [u8]) -> Option<()> {
    if text.len() != out.len().checked_mul(2)? {
        return None;
    }
    for (pair, byte) in text.chunks_exact(2).zip(out.iter_mut()) {
        let [hi, lo] = pair else { return None };
        *byte = hex_digit(*hi)?
            .checked_mul(16)?
            .checked_add(hex_digit(*lo)?)?;
    }
    Some(())
}

impl FileName {
    /// Chemin dans le dossier du coffre.
    #[must_use]
    pub fn path(&self) -> String {
        match self {
            Self::Head => String::from(HEAD),
            Self::HeadNew => String::from(HEAD_NEW),
            Self::Entry { id, version } => file_name(id, *version),
        }
    }

    /// Nom de ce chemin, ou `None` si ce n'est pas exactement l'un des noms
    /// du coffre (hexadécimal minuscule, 32 chiffres pour l'identifiant, 16
    /// pour la version, version non nulle).
    #[must_use]
    pub fn parse(path: &str) -> Option<Self> {
        match path {
            HEAD => return Some(Self::Head),
            HEAD_NEW => return Some(Self::HeadNew),
            _ => {}
        }
        let rest = path.strip_prefix("e/")?.as_bytes();
        let (id_hex, rest) = rest.split_at_checked(32)?;
        let version_hex = rest.strip_prefix(b"-")?;
        let mut id = [0u8; 16];
        parse_hex(id_hex, &mut id)?;
        let mut version = [0u8; 8];
        parse_hex(version_hex, &mut version)?;
        let version = u64::from_be_bytes(version);
        (version != 0).then_some(Self::Entry { id, version })
    }
}

/// Refus du stockage. Aucune variante ne porte le contenu d'un fichier.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StoreError {
    /// Le fichier n'existe pas.
    NotFound,
    /// Création exclusive d'un fichier qui existe déjà.
    Exists,
    /// Le fichier dépasse la borne de lecture.
    TooLarge,
    /// Le stockage a échoué (disque, service `fs`, coupure).
    Io,
}

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NotFound => "fichier absent",
            Self::Exists => "fichier déjà présent",
            Self::TooLarge => "fichier trop grand",
            Self::Io => "stockage indisponible",
        })
    }
}

impl core::error::Error for StoreError {}

/// Dossier du coffre.
pub trait Store {
    /// Contenu de `name`, s'il ne dépasse pas `max` octets.
    ///
    /// # Errors
    /// [`StoreError::NotFound`], [`StoreError::TooLarge`] ou
    /// [`StoreError::Io`].
    fn read(&self, name: &FileName, max: usize) -> Result<Vec<u8>, StoreError>;

    /// Crée `name` avec `bytes` ; refuse s'il existe.
    ///
    /// # Errors
    /// [`StoreError::Exists`] ou [`StoreError::Io`].
    fn write_new(&mut self, name: &FileName, bytes: &[u8]) -> Result<(), StoreError>;

    /// Rend durable tout ce qui précède : contenus et opérations de noms.
    ///
    /// # Errors
    /// [`StoreError::Io`].
    fn sync(&mut self) -> Result<(), StoreError>;

    /// Renomme `from` en `to`, en remplaçant `to` d'un coup (atomique).
    ///
    /// # Errors
    /// [`StoreError::NotFound`] si `from` manque, ou [`StoreError::Io`].
    fn replace(&mut self, from: &FileName, to: &FileName) -> Result<(), StoreError>;

    /// Efface `name`.
    ///
    /// # Errors
    /// [`StoreError::NotFound`] ou [`StoreError::Io`].
    fn remove(&mut self, name: &FileName) -> Result<(), StoreError>;

    /// Ajoute à `out` les noms présents, dans l'ordre de [`FileName`], s'ils
    /// ne sont pas plus de `max` ; sinon n'ajoute rien. Un dossier hostile
    /// peut contenir n'importe quel nombre de noms.
    ///
    /// # Errors
    /// [`StoreError::TooLarge`] au-delà de `max`, ou [`StoreError::Io`].
    fn list(&self, out: &mut Vec<FileName>, max: usize) -> Result<(), StoreError>;
}

/// Un dossier emprunté est un dossier : l'appelant le garde après coup.
impl<S: Store + ?Sized> Store for &mut S {
    fn read(&self, name: &FileName, max: usize) -> Result<Vec<u8>, StoreError> {
        (**self).read(name, max)
    }

    fn write_new(&mut self, name: &FileName, bytes: &[u8]) -> Result<(), StoreError> {
        (**self).write_new(name, bytes)
    }

    fn sync(&mut self) -> Result<(), StoreError> {
        (**self).sync()
    }

    fn replace(&mut self, from: &FileName, to: &FileName) -> Result<(), StoreError> {
        (**self).replace(from, to)
    }

    fn remove(&mut self, name: &FileName) -> Result<(), StoreError> {
        (**self).remove(name)
    }

    fn list(&self, out: &mut Vec<FileName>, max: usize) -> Result<(), StoreError> {
        (**self).list(out, max)
    }
}

/// Ce qui survit à une panne, pour [`MemStore::after_crash`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Crash {
    /// Tout ce qui a été fait survit (disque à écriture immédiate).
    Kept,
    /// Rien de ce qui suit la dernière synchronisation ne survit.
    Lost,
    /// Les opérations de noms survivent, mais tout contenu écrit depuis la
    /// dernière synchronisation est tronqué à sa première moitié.
    Torn,
}

/// Stockage en mémoire, qui peut être coupé.
#[derive(Clone, Debug, Default)]
pub struct MemStore {
    /// État vu par le programme.
    files: BTreeMap<FileName, Vec<u8>>,
    /// État à la dernière synchronisation.
    durable: BTreeMap<FileName, Vec<u8>>,
    /// Noms créés depuis la dernière synchronisation (contenu non durable).
    unsynced: BTreeSet<FileName>,
    /// Appels qui modifient, refusés compris.
    operations: u64,
    /// Coupure après cette opération.
    cut_after: Option<u64>,
}

impl MemStore {
    /// Dossier vide.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Coupe le stockage après la `n`-ième opération qui modifie (comptée
    /// depuis la création) : les suivantes, et toute lecture, échouent par
    /// [`StoreError::Io`].
    pub fn cut_after(&mut self, n: u64) {
        self.cut_after = Some(n);
    }

    /// Vrai si la coupure a eu lieu.
    #[must_use]
    pub fn is_cut(&self) -> bool {
        self.cut_after.is_some_and(|n| self.operations > n)
    }

    /// Appels qui modifient faits jusqu'ici, refusés compris.
    #[must_use]
    pub fn operations(&self) -> u64 {
        self.operations
    }

    /// Le disque après une panne survenue maintenant, tel que le verra le
    /// démarrage suivant (sans coupure).
    #[must_use]
    pub fn after_crash(&self, crash: Crash) -> Self {
        let files = match crash {
            Crash::Kept => self.files.clone(),
            Crash::Lost => self.durable.clone(),
            Crash::Torn => self
                .files
                .iter()
                .map(|(name, bytes)| {
                    let kept = if self.unsynced.contains(name) {
                        bytes.get(..bytes.len() / 2).unwrap_or_default().to_vec()
                    } else {
                        bytes.clone()
                    };
                    (*name, kept)
                })
                .collect(),
        };
        Self {
            durable: files.clone(),
            files,
            ..Self::default()
        }
    }

    /// Compte un appel qui modifie ; refuse s'il tombe après la coupure.
    fn begin(&mut self) -> Result<(), StoreError> {
        self.operations = self.operations.saturating_add(1);
        if self.is_cut() {
            Err(StoreError::Io)
        } else {
            Ok(())
        }
    }

    fn check_read(&self) -> Result<(), StoreError> {
        if self.is_cut() {
            Err(StoreError::Io)
        } else {
            Ok(())
        }
    }
}

impl Store for MemStore {
    fn read(&self, name: &FileName, max: usize) -> Result<Vec<u8>, StoreError> {
        self.check_read()?;
        let bytes = self.files.get(name).ok_or(StoreError::NotFound)?;
        if bytes.len() > max {
            return Err(StoreError::TooLarge);
        }
        Ok(bytes.clone())
    }

    fn write_new(&mut self, name: &FileName, bytes: &[u8]) -> Result<(), StoreError> {
        self.begin()?;
        if self.files.contains_key(name) {
            return Err(StoreError::Exists);
        }
        self.files.insert(*name, bytes.to_vec());
        self.unsynced.insert(*name);
        Ok(())
    }

    fn sync(&mut self) -> Result<(), StoreError> {
        self.begin()?;
        self.durable.clone_from(&self.files);
        self.unsynced.clear();
        Ok(())
    }

    fn replace(&mut self, from: &FileName, to: &FileName) -> Result<(), StoreError> {
        self.begin()?;
        let bytes = self.files.remove(from).ok_or(StoreError::NotFound)?;
        self.files.insert(*to, bytes);
        if self.unsynced.remove(from) {
            self.unsynced.insert(*to);
        } else {
            self.unsynced.remove(to);
        }
        Ok(())
    }

    fn remove(&mut self, name: &FileName) -> Result<(), StoreError> {
        self.begin()?;
        self.files.remove(name).ok_or(StoreError::NotFound)?;
        self.unsynced.remove(name);
        Ok(())
    }

    fn list(&self, out: &mut Vec<FileName>, max: usize) -> Result<(), StoreError> {
        self.check_read()?;
        if self.files.len() > max {
            return Err(StoreError::TooLarge);
        }
        out.extend(self.files.keys().copied());
        Ok(())
    }
}
