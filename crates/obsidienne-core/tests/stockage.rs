//! Stockage et compteur simulés (plan O.2, tâche 1) : noms de fichiers
//! stricts, lecture bornée, création exclusive, remplacement, coupure après
//! la n-ième opération et état après la panne selon ce qui était
//! synchronisé.

#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use obsidienne_core::counter::{Counter, CounterError, MemCounter};
use obsidienne_core::store::{Crash, FileName, MemStore, Store, StoreError};
use obsidienne_format::RollbackRecord;

const ID: [u8; 16] = [0xab; 16];

fn entry(version: u64) -> FileName {
    FileName::Entry { id: ID, version }
}

#[test]
fn names_are_strict_and_round_trip() {
    for name in [FileName::Head, FileName::HeadNew, entry(1), entry(u64::MAX)] {
        assert_eq!(FileName::parse(&name.path()), Some(name));
    }
    assert_eq!(FileName::Head.path(), "head");
    assert_eq!(FileName::HeadNew.path(), "head.new");
    assert_eq!(
        entry(2).path(),
        "e/abababababababababababababababab-0000000000000002"
    );
    for bad in [
        "",
        "Head",
        "head ",
        "head.old",
        "e/",
        "e/abababababababababababababababab-0000000000000000",
        "e/ABABABABABABABABABABABABABABABAB-0000000000000001",
        "e/abababababababababababababababab-000000000000001",
        "e/abababababababababababababababab-00000000000000011",
        "e/abababababababababababababababa-0000000000000001",
        "e/abababababababababababababababab_0000000000000001",
        "e/../head",
        "../head",
        "e/abababababababababababababababab-000000000000000g",
        "e/abababababababababababababababab-+000000000000001",
    ] {
        assert_eq!(FileName::parse(bad), None, "{bad:?}");
    }
}

#[test]
fn write_read_replace_remove_list() {
    let mut s = MemStore::new();
    assert_eq!(s.read(&FileName::Head, 10), Err(StoreError::NotFound));
    s.write_new(&FileName::HeadNew, b"abc").unwrap();
    assert_eq!(
        s.write_new(&FileName::HeadNew, b"x"),
        Err(StoreError::Exists)
    );
    assert_eq!(s.read(&FileName::HeadNew, 3).unwrap(), b"abc");
    assert_eq!(s.read(&FileName::HeadNew, 2), Err(StoreError::TooLarge));
    s.replace(&FileName::HeadNew, &FileName::Head).unwrap();
    assert_eq!(s.read(&FileName::HeadNew, 9), Err(StoreError::NotFound));
    assert_eq!(s.read(&FileName::Head, 9).unwrap(), b"abc");
    // Le remplacement écrase la cible.
    s.write_new(&FileName::HeadNew, b"def").unwrap();
    s.replace(&FileName::HeadNew, &FileName::Head).unwrap();
    assert_eq!(s.read(&FileName::Head, 9).unwrap(), b"def");
    assert_eq!(
        s.replace(&FileName::HeadNew, &FileName::Head),
        Err(StoreError::NotFound)
    );
    s.write_new(&entry(1), b"e1").unwrap();
    let mut names = Vec::new();
    s.list(&mut names, 16).unwrap();
    assert_eq!(names, [FileName::Head, entry(1)]);
    s.remove(&entry(1)).unwrap();
    assert_eq!(s.remove(&entry(1)), Err(StoreError::NotFound));
    names.clear();
    s.list(&mut names, 16).unwrap();
    assert_eq!(names, [FileName::Head]);
    // Chaque appel qui modifie compte, refusé ou non : 9.
    assert_eq!(s.operations(), 9);
}

/// Un dossier hostile peut contenir n'importe quel nombre de noms : la liste
/// est bornée par l'appelant, et refusée au-delà sans rien ajouter.
#[test]
fn listing_is_bounded() {
    let mut s = MemStore::new();
    for v in 1..=3 {
        s.write_new(&entry(v), b"e").unwrap();
    }
    let mut names = Vec::new();
    s.list(&mut names, 3).unwrap();
    assert_eq!(names.len(), 3);
    let mut names = Vec::new();
    assert_eq!(s.list(&mut names, 2), Err(StoreError::TooLarge));
    assert!(names.is_empty());
}

#[test]
fn cut_after_n_operations_freezes_the_store() {
    let mut s = MemStore::new();
    s.cut_after(2);
    s.write_new(&entry(1), b"a").unwrap();
    s.sync().unwrap();
    assert_eq!(s.write_new(&entry(2), b"b"), Err(StoreError::Io));
    assert_eq!(s.sync(), Err(StoreError::Io));
    assert_eq!(s.remove(&entry(1)), Err(StoreError::Io));
    assert_eq!(s.replace(&entry(1), &FileName::Head), Err(StoreError::Io));
    // Les lectures aussi échouent : la machine est arrêtée.
    assert_eq!(s.read(&entry(1), 9), Err(StoreError::Io));
    assert_eq!(s.list(&mut Vec::new(), 16), Err(StoreError::Io));
    assert!(s.is_cut());
    let after = s.after_crash(Crash::Kept);
    assert_eq!(after.read(&entry(1), 9).unwrap(), b"a");
    assert_eq!(after.read(&entry(2), 9), Err(StoreError::NotFound));
    assert!(!after.is_cut());
}

#[test]
fn crash_keeps_only_what_was_synchronised() {
    let mut s = MemStore::new();
    s.write_new(&entry(1), b"durable").unwrap();
    s.sync().unwrap();
    s.write_new(&entry(2), b"pas encore").unwrap();
    s.write_new(&FileName::HeadNew, b"0123456789").unwrap();
    s.replace(&FileName::HeadNew, &FileName::Head).unwrap();
    s.remove(&entry(1)).unwrap();

    // Tout ce qui a été fait survit.
    let kept = s.after_crash(Crash::Kept);
    assert_eq!(kept.read(&FileName::Head, 99).unwrap(), b"0123456789");
    assert_eq!(kept.read(&entry(1), 99), Err(StoreError::NotFound));

    // Rien de ce qui suit la dernière synchronisation ne survit.
    let lost = s.after_crash(Crash::Lost);
    let mut names = Vec::new();
    lost.list(&mut names, 16).unwrap();
    assert_eq!(names, [entry(1)]);
    assert_eq!(lost.read(&entry(1), 99).unwrap(), b"durable");

    // Opérations de nom faites, contenus non synchronisés tronqués.
    let torn = s.after_crash(Crash::Torn);
    assert_eq!(torn.read(&FileName::Head, 99).unwrap(), b"01234");
    assert_eq!(torn.read(&entry(2), 99).unwrap(), b"pas e");
    assert_eq!(torn.read(&entry(1), 99), Err(StoreError::NotFound));
}

#[test]
fn sync_makes_everything_durable() {
    let mut s = MemStore::new();
    s.write_new(&FileName::HeadNew, b"h").unwrap();
    s.replace(&FileName::HeadNew, &FileName::Head).unwrap();
    s.sync().unwrap();
    for crash in [Crash::Kept, Crash::Lost, Crash::Torn] {
        let after = s.after_crash(crash);
        assert_eq!(after.read(&FileName::Head, 9).unwrap(), b"h", "{crash:?}");
    }
}

#[test]
fn errors_are_described_in_french() {
    assert_eq!(StoreError::NotFound.to_string(), "fichier absent");
    assert_eq!(StoreError::Exists.to_string(), "fichier déjà présent");
    assert_eq!(StoreError::TooLarge.to_string(), "fichier trop grand");
    assert_eq!(StoreError::Io.to_string(), "stockage indisponible");
    assert_eq!(CounterError.to_string(), "compteur indisponible");
}

fn record(generation_byte: u8) -> RollbackRecord {
    let mut bytes = [0u8; 48];
    bytes[0] = generation_byte;
    bytes[8] = 0x5a;
    RollbackRecord::from_bytes(&bytes).unwrap()
}

#[test]
fn counter_keeps_the_last_record_and_can_fail() {
    let mut c = MemCounter::new();
    assert_eq!(c.load(), Ok(None));
    c.store(&record(1)).unwrap();
    c.store(&record(2)).unwrap();
    assert_eq!(c.load(), Ok(Some(record(2))));
    c.fail(true);
    assert_eq!(c.load(), Err(CounterError));
    assert_eq!(c.store(&record(3)), Err(CounterError));
    c.fail(false);
    assert_eq!(c.load(), Ok(Some(record(2))));
}

/// Un dossier et un compteur empruntés agissent sur l'original.
#[test]
fn borrowed_store_and_counter_reach_the_original() {
    fn fill<S: Store>(mut store: S) -> Vec<FileName> {
        store.write_new(&FileName::HeadNew, b"abc").unwrap();
        store.sync().unwrap();
        store.replace(&FileName::HeadNew, &FileName::Head).unwrap();
        store.write_new(&entry(1), b"e").unwrap();
        store.write_new(&entry(2), b"f").unwrap();
        store.remove(&entry(1)).unwrap();
        assert_eq!(store.read(&FileName::Head, 3).unwrap(), b"abc");
        let mut names = Vec::new();
        store.list(&mut names, 2).unwrap();
        names
    }
    fn range<C: Counter>(mut counter: C, record: &RollbackRecord) -> Option<RollbackRecord> {
        assert_eq!(counter.load().unwrap(), None);
        counter.store(record).unwrap();
        counter.load().unwrap()
    }
    let mut store = MemStore::new();
    assert_eq!(fill(&mut store), [FileName::Head, entry(2)]);
    assert_eq!(store.operations(), 6);
    assert_eq!(store.read(&entry(2), 1).unwrap(), b"f");
    assert_eq!(store.read(&entry(1), 1), Err(StoreError::NotFound));

    let record = RollbackRecord::from_bytes(&[0; 48]).unwrap();
    let mut counter = MemCounter::new();
    assert_eq!(range(&mut counter, &record), Some(record.clone()));
    assert_eq!(counter.load().unwrap(), Some(record));
}
