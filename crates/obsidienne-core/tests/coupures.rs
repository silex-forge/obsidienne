//! Écriture atomique (plan O.2, tâche 4 ; attaque V19) : une coupure après
//! n'importe quelle opération d'écriture laisse l'ancienne génération ou la
//! nouvelle, jamais un mélange ; les restes sont effacés à l'ouverture.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

mod commun;

use commun::{TestRng, delete, login, names, password, vsk};
use obsidienne_core::counter::{Counter, MemCounter};
use obsidienne_core::entries::EntryDraft;
use obsidienne_core::store::{Crash, FileName, MemStore, Store, StoreError};
use obsidienne_core::ticket::MemTickets;
use obsidienne_core::vault::{Locked, MAX_NAMES, Open, Unsettled, VaultError};
use obsidienne_format::{EntryId, limits};

type Borrowed<'a> = Open<&'a mut MemStore, &'a mut MemCounter, MemTickets>;

/// Ce qu'un coffre montre : génération, puis titre, version et mot de passe
/// de chaque entrée, par titre (l'identifiant d'une entrée neuve est tiré au
/// sort : il diffère d'un essai à l'autre).
type State = (u64, Vec<(String, u64, Vec<u8>)>);

fn state(open: &mut Borrowed<'_>) -> State {
    let listed: Vec<_> = open
        .records()
        .iter()
        .map(|r| (r.id, r.version, r.meta.title.as_str().to_owned()))
        .collect();
    let mut entries: Vec<_> = listed
        .into_iter()
        .map(|(id, version, title)| (title, version, password(open, id)))
        .collect();
    entries.sort();
    (open.generation(), entries)
}

fn open<'a>(store: &'a mut MemStore, counter: &'a mut MemCounter) -> Borrowed<'a> {
    Locked::new(store, counter, MemTickets::new())
        .open(vsk(0), None)
        .unwrap()
}

/// Coffre de départ : deux entrées, dont `id` est la première créée.
fn base() -> (MemStore, MemCounter, EntryId) {
    let (mut store, mut counter) = (MemStore::new(), MemCounter::new());
    let mut rng = TestRng(40);
    let mut vault = Locked::create(
        &mut store,
        &mut counter,
        MemTickets::new(),
        vsk(0),
        &mut rng,
    )
    .unwrap();
    let id = vault
        .upsert(login("Banque", b"ancien"), 1, &mut rng)
        .unwrap();
    vault
        .upsert(login("Courriel", b"autre"), 1, &mut rng)
        .unwrap();
    drop(vault);
    (store, counter, id)
}

type Operation = fn(&mut Borrowed<'_>, EntryId) -> Result<(), VaultError>;

fn create(vault: &mut Borrowed<'_>, _: EntryId) -> Result<(), VaultError> {
    vault
        .upsert(login("Forge", b"neuf"), 2, &mut TestRng(41))
        .map(|_| ())
}

fn modify(vault: &mut Borrowed<'_>, id: EntryId) -> Result<(), VaultError> {
    let draft = EntryDraft {
        id: Some(id),
        ..login("Banque", b"nouveau")
    };
    vault.upsert(draft, 2, &mut TestRng(41)).map(|_| ())
}

fn remove(vault: &mut Borrowed<'_>, id: EntryId) -> Result<(), VaultError> {
    delete(vault, id, &mut TestRng(41))
}

#[test]
#[cfg_attr(
    miri,
    ignore = "une centaine d'ouvertures : hors du plafond de durée sous Miri"
)]
fn coupure_a_chaque_ecriture() {
    let operations: [(&str, Operation, u64); 3] = [
        ("créer", create, 5),
        ("modifier", modify, 6),
        ("supprimer", remove, 5),
    ];
    for (what, operation, expected_steps) in operations {
        let (store, counter, id) = base();
        // Avant, et après sans coupure.
        let (mut s, mut c) = (store.clone(), counter.clone());
        let before = state(&mut open(&mut s, &mut c));
        let start = s.operations();
        let mut vault = open(&mut s, &mut c);
        operation(&mut vault, id).unwrap();
        let after = state(&mut vault);
        drop(vault);
        let steps = s.operations() - start;
        assert_eq!(steps, expected_steps, "{what}");
        assert_ne!(before, after);
        assert_eq!(after.0, before.0 + 1);

        for cut in 0..=steps {
            let (mut s, mut c) = (store.clone(), counter.clone());
            // Le dossier se coupe après `cut` opérations de l'écriture
            // (l'ouverture d'un dossier sans reste n'en fait aucune).
            s.cut_after(start + cut);
            let mut vault = open(&mut s, &mut c);
            let result = operation(&mut vault, id);
            drop(vault);
            for crash in [Crash::Kept, Crash::Lost, Crash::Torn] {
                let mut disk = s.after_crash(crash);
                let mut counter = c.clone();
                let mut reopened = open(&mut disk, &mut counter);
                let found = state(&mut reopened);
                let mut cited = vec![FileName::Head];
                cited.extend(reopened.records().iter().map(|r| FileName::Entry {
                    id: r.id,
                    version: r.version,
                }));
                drop(reopened);
                let context = format!("{what}, coupure après {cut}, {crash:?}, {result:?}");
                // Jamais un mélange.
                assert!(found == before || found == after, "{context}");
                let expected = match result {
                    Ok(()) => &after,
                    Err(VaultError::Store(StoreError::Io)) => &before,
                    Err(VaultError::Unsettled(Unsettled::NotDurable)) if crash == Crash::Lost => {
                        &before
                    }
                    Err(VaultError::Unsettled(Unsettled::NotDurable)) => &after,
                    Err(other) => panic!("{context} : {other:?}"),
                };
                assert_eq!(&found, expected, "{context}");
                // L'ouverture a effacé les restes : le dossier ne contient
                // que `head` et les fichiers que le catalogue cite.
                assert_eq!(names(&disk), cited, "{context}");
                // Et le compteur a rattrapé le dossier.
                assert_eq!(
                    counter.load().unwrap().unwrap().generation(),
                    found.0,
                    "{context}"
                );
            }
        }
    }
}

#[test]
fn attaque_v19_restes_effaces_a_l_ouverture() {
    let (mut store, mut counter, id) = base();
    let cited = names(&store);
    // Restes plantés : un `head.new` (ici un `head` valide d'un autre
    // coffre, de génération supérieure), une version future et une version
    // passée d'une entrée citée, une entrée que personne ne cite.
    store
        .write_new(&FileName::HeadNew, &commun::head_at(9, 77))
        .unwrap();
    let planted = [
        FileName::Entry { id, version: 2 },
        FileName::Entry {
            id,
            version: u64::MAX,
        },
        FileName::Entry {
            id: [0xee; 16],
            version: 1,
        },
    ];
    for name in &planted {
        store.write_new(name, b"reste").unwrap();
    }
    let mut vault = open(&mut store, &mut counter);
    assert_eq!(vault.generation(), 3);
    assert_eq!(password(&mut vault, id), b"ancien");
    drop(vault);
    assert_eq!(names(&store), cited);
}

#[test]
#[cfg_attr(miri, ignore = "8 195 fichiers : hors du plafond de durée sous Miri")]
fn attaque_v19_dossier_inonde() {
    // Un dossier qui contient plus de noms que l'ouverture n'accepte d'en
    // examiner : le coffre s'ouvre quand même, sans ramasser.
    assert_eq!(MAX_NAMES, 2 * limits::MAX_ENTRIES + 2);
    let (mut store, mut counter, id) = base();
    let mut junk = [0u8; 16];
    let room = MAX_NAMES - names(&store).len();
    for n in 0..=room as u64 {
        junk[8..].copy_from_slice(&n.to_be_bytes());
        store
            .write_new(
                &FileName::Entry {
                    id: junk,
                    version: 1,
                },
                b"",
            )
            .unwrap();
        if n + 1 == room as u64 {
            // À la borne exacte, tout est ramassé.
            let mut at_bound = store.clone();
            let mut c = counter.clone();
            drop(open(&mut at_bound, &mut c));
            assert_eq!(names(&at_bound).len(), 3);
        }
    }
    let total = names_count(&store);
    assert_eq!(total, MAX_NAMES + 1);
    let mut vault = open(&mut store, &mut counter);
    assert_eq!(password(&mut vault, id), b"ancien");
    drop(vault);
    assert_eq!(names_count(&store), total);
}

fn names_count(store: &MemStore) -> usize {
    let mut all = Vec::new();
    store.list(&mut all, usize::MAX).unwrap();
    all.len()
}

#[test]
fn opening_survives_a_store_that_cannot_remove() {
    // Le ramassage est fait au mieux : un effacement refusé ne ferme pas le
    // coffre.
    let (store, counter, id) = base();
    let mut flaky = commun::FlakyStore::default();
    flaky.inner = store;
    flaky.inner.write_new(&FileName::HeadNew, b"reste").unwrap();
    flaky
        .inner
        .write_new(&FileName::Entry { id, version: 7 }, b"reste")
        .unwrap();
    flaky.fail_nth(1);
    let mut vault = Locked::new(flaky, counter, MemTickets::new())
        .open(vsk(0), None)
        .unwrap();
    assert_eq!(password(&mut vault, id), b"ancien");
    // Le premier effacement a échoué, le second a eu lieu.
    assert_eq!(names(vault.store()).len(), 4);
}
