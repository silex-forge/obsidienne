//! Outils communs aux tests du moteur : aléa déterministe, clés de
//! démonstration (aucune clé réelle), coffres fabriqués par le format.

#![allow(dead_code, clippy::unwrap_used, clippy::cast_possible_truncation)]

use obsidienne_core::counter::MemCounter;
use obsidienne_core::store::{FileName, MemStore, Store};
use obsidienne_core::vault::{Locked, Open};
use obsidienne_format::{
    Catalogue, EntryBody, Kind, Meta, Record, Settings, Text, entry, head, keys,
};
use onyx_crypto::digest::sha256;
use onyx_crypto::{Key32, RandomError, RandomSource};

/// Source déterministe : compteur passé dans SplitMix64 (pas cryptographique).
pub struct TestRng(pub u64);

impl RandomSource for TestRng {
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
pub type TestOpen = Open<MemStore, MemCounter>;
/// Coffre de test verrouillé.
pub type TestLocked = Locked<MemStore, MemCounter>;

/// Coffre vide neuf, ouvert, sous `vsk(0)`.
pub fn fresh(seed: u64) -> TestOpen {
    Locked::create(
        MemStore::new(),
        MemCounter::new(),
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
    let ek = Key32::random(&mut rng).unwrap();
    let body = EntryBody {
        notes: Some(onyx_crypto::SecretBytes::copy_of(b"note de test")),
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
