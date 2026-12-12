//! Outils communs aux tests du moteur : aléa déterministe, clés de
//! démonstration (aucune clé réelle), coffres fabriqués par le format.

#![allow(
    dead_code,
    missing_docs,
    clippy::unwrap_used,
    clippy::cast_possible_truncation,
    clippy::arithmetic_side_effects
)]

use std::cell::Cell;

use obsidienne_core::clock::Instant;
use obsidienne_core::counter::{Counter, CounterError, MemCounter};
use obsidienne_core::entries::EntryDraft;
use obsidienne_core::store::{FileName, MemStore, Store, StoreError};
use obsidienne_core::ticket::{Action, MemTickets};
use obsidienne_core::vault::{Locked, Open, VaultError};
use obsidienne_format::crypto::digest::sha256;
use obsidienne_format::crypto::{
    CryptoError, EntropySource, Key32, RandomError, RandomSource, SecretBytes, aead, once,
};
use obsidienne_format::{
    Catalogue, EntryBody, EntryId, Kind, Meta, Record, RollbackRecord, Settings, Text, entry, head,
    keys,
};

/// Source déterministe : compteur passé dans SplitMix64 (pas cryptographique).
pub struct TestRng(pub u64);

impl RandomSource for TestRng {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), CryptoError> {
        once::fill(self, out)
    }

    fn nonce(&mut self) -> Result<aead::Nonce, CryptoError> {
        once::nonce(self)
    }

    fn key(&mut self) -> Result<Key32, CryptoError> {
        once::key(self)
    }
}

impl EntropySource for TestRng {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), RandomError> {
        for b in out {
            self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            *b = (z ^ (z >> 31)) as u8;
        }
        Ok(())
    }
}

/// Source qui refuse toujours.
pub struct NoRng;

impl RandomSource for NoRng {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), CryptoError> {
        once::fill(self, out)
    }

    fn nonce(&mut self) -> Result<aead::Nonce, CryptoError> {
        once::nonce(self)
    }

    fn key(&mut self) -> Result<Key32, CryptoError> {
        once::key(self)
    }
}

impl EntropySource for NoRng {
    fn fill(&mut self, _: &mut [u8]) -> Result<(), RandomError> {
        Err(RandomError)
    }
}

/// VSK de démonstration : octets `first`, `first + 1`, …
pub fn vsk(first: u8) -> Key32 {
    let mut k = [0u8; 32];
    for (i, b) in k.iter_mut().enumerate() {
        *b = first.wrapping_add(i as u8);
    }
    Key32::from_bytes(k)
}

/// Coffre de test en mémoire.
pub type TestOpen = Open<MemStore, MemCounter, MemTickets>;
/// Coffre de test verrouillé.
pub type TestLocked = Locked<MemStore, MemCounter, MemTickets>;

/// Coffre vide neuf, ouvert, sous `vsk(0)`.
pub fn fresh(seed: u64) -> TestOpen {
    Locked::create(
        MemStore::new(),
        MemCounter::new(),
        MemTickets::new(),
        vsk(0),
        &mut TestRng(seed),
    )
    .unwrap()
}

/// `head` vide fabriqué par le format, à la génération voulue, sous `vsk(0)`.
pub fn head_at(generation: u64, seed: u64) -> Vec<u8> {
    let mut rng = TestRng(seed);
    let created = head::create(&vsk(0), None, &mut rng).unwrap();
    let keys = keys::derive(&created.vk, &created.header.vault_uuid).unwrap();
    let mut header = created.header.clone();
    header.generation = generation;
    let catalogue = Catalogue {
        settings: Settings::DEFAULT,
        records: Vec::new(),
    };
    head::seal(
        &header,
        &created.wraps,
        &keys.catalogue,
        &catalogue,
        &mut rng,
    )
    .unwrap()
}

/// `head` de génération 1 sous `vsk(0)` qui cite une note, et le fichier de
/// cette note (identifiant `[7; 16]`, version 1), fabriqués par le format.
pub fn head_with_note(seed: u64) -> (Vec<u8>, FileName, Vec<u8>) {
    let mut rng = TestRng(seed);
    let created = head::create(&vsk(0), None, &mut rng).unwrap();
    let uuid = created.header.vault_uuid;
    let keys = keys::derive(&created.vk, &uuid).unwrap();
    let (id, version) = ([7u8; 16], 1);
    let ek = RandomSource::key(&mut rng).unwrap();
    let body = EntryBody {
        notes: Some(SecretBytes::copy_of(b"note de test")),
        ..EntryBody::default()
    };
    let file = entry::seal_entry(&uuid, &id, version, &ek, &body, &mut rng).unwrap();
    let (ek_nonce, ek_sealed) =
        entry::wrap_entry_key(&keys.wrap, &uuid, &id, version, &ek, &mut rng).unwrap();
    let record = Record {
        id,
        version,
        digest: sha256(&file),
        ek_nonce,
        ek_sealed,
        kind: Kind::Note,
        created: 1,
        modified: 1,
        meta: Meta {
            title: Text::new("Note de test").unwrap(),
            username: None,
            links: Vec::new(),
            tags: Vec::new(),
        },
    };
    let catalogue = Catalogue {
        settings: Settings::DEFAULT,
        records: vec![record],
    };
    let head = head::seal(
        &created.header,
        &created.wraps,
        &keys.catalogue,
        &catalogue,
        &mut rng,
    )
    .unwrap();
    (head, FileName::Entry { id, version }, file)
}

/// Dossier qui ne contient que ce `head`, synchronisé.
pub fn store_with(head: &[u8]) -> MemStore {
    let mut store = MemStore::new();
    store.write_new(&FileName::Head, head).unwrap();
    store.sync().unwrap();
    store
}

/// Instant de départ des tests.
pub const T0: Instant = Instant::from_millis(1_000);

/// Brouillon d'un identifiant de connexion neuf, sans lien.
pub fn login(title: &str, password: &[u8]) -> EntryDraft {
    EntryDraft {
        id: None,
        kind: Kind::Login,
        meta: Meta {
            title: Text::new(title).unwrap(),
            username: None,
            links: Vec::new(),
            tags: Vec::new(),
        },
        body: EntryBody {
            password: Some(SecretBytes::copy_of(password)),
            ..EntryBody::default()
        },
    }
}

/// Révèle une entrée avec un ticket émis pour cela à l'instant `T0`.
pub fn reveal<S: Store, C: Counter>(
    open: &mut Open<S, C, MemTickets>,
    id: EntryId,
) -> Result<EntryBody, VaultError> {
    let ticket = open.tickets_mut().issue(Action::Reveal(id), T0);
    open.reveal(ticket, id, T0)
}

/// Mot de passe révélé d'une entrée.
pub fn password<S: Store, C: Counter>(open: &mut Open<S, C, MemTickets>, id: EntryId) -> Vec<u8> {
    let body = reveal(open, id).unwrap();
    body.password.as_ref().unwrap().expose().to_vec()
}

/// Supprime une entrée avec un ticket émis pour cela à l'instant `T0`.
pub fn delete<S: Store, C: Counter>(
    open: &mut Open<S, C, MemTickets>,
    id: EntryId,
    rng: &mut dyn RandomSource,
) -> Result<(), VaultError> {
    let ticket = open.tickets_mut().issue(Action::Delete(id), T0);
    open.delete(ticket, id, T0, rng)
}

/// Noms présents dans un dossier.
pub fn names<S: Store>(store: &S) -> Vec<FileName> {
    let mut names = Vec::new();
    store.list(&mut names, 10_000).unwrap();
    names
}

/// Dossier dont une opération choisie échoue une fois, sans effet, puis
/// qui refonctionne (erreur passagère).
#[derive(Debug, Default)]
pub struct FlakyStore {
    pub inner: MemStore,
    countdown: Cell<Option<u64>>,
}

impl FlakyStore {
    /// La `n`-ième opération qui modifie, à compter de maintenant, échoue.
    pub fn fail_nth(&self, n: u64) {
        self.countdown.set(Some(n));
    }

    fn step(&self) -> Result<(), StoreError> {
        match self.countdown.get() {
            Some(1) => {
                self.countdown.set(None);
                Err(StoreError::Io)
            }
            Some(n) => {
                self.countdown.set(Some(n - 1));
                Ok(())
            }
            None => Ok(()),
        }
    }
}

impl Store for FlakyStore {
    fn read(&self, name: &FileName, max: usize) -> Result<Vec<u8>, StoreError> {
        self.inner.read(name, max)
    }
    fn write_new(&mut self, name: &FileName, bytes: &[u8]) -> Result<(), StoreError> {
        self.step()?;
        self.inner.write_new(name, bytes)
    }
    fn sync(&mut self) -> Result<(), StoreError> {
        self.step()?;
        self.inner.sync()
    }
    fn replace(&mut self, from: &FileName, to: &FileName) -> Result<(), StoreError> {
        self.step()?;
        self.inner.replace(from, to)
    }
    fn remove(&mut self, name: &FileName) -> Result<(), StoreError> {
        self.step()?;
        self.inner.remove(name)
    }
    fn list(&self, out: &mut Vec<FileName>, max: usize) -> Result<(), StoreError> {
        self.inner.list(out, max)
    }
}

/// Compteur dont le test coupe et rétablit l'écriture à travers un emprunt
/// partagé.
#[derive(Debug, Default)]
pub struct FlakyCounter {
    pub inner: MemCounter,
    pub failing: Cell<bool>,
}

impl Counter for FlakyCounter {
    fn load(&self) -> Result<Option<RollbackRecord>, CounterError> {
        self.inner.load()
    }
    fn store(&mut self, record: &RollbackRecord) -> Result<(), CounterError> {
        if self.failing.get() {
            return Err(CounterError);
        }
        self.inner.store(record)
    }
}
