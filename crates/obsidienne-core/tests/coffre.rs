//! Créer, verrouiller et rouvrir un coffre (plan O.2, tâche 2) ;
//! anti-retour arrière rejoué à travers le moteur (attaque V12).

#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

mod commun;

use commun::{NoRng, TestRng, fresh, head_at, store_with, vsk};
use obsidienne_core::counter::{Counter, CounterError, MemCounter};
use obsidienne_core::store::{Crash, FileName, MemStore, Store, StoreError};
use obsidienne_core::ticket::MemTickets;
use obsidienne_core::vault::{Locked, VaultError};
use obsidienne_format::crypto::CryptoError;
use obsidienne_format::{FormatError, RollbackRecord, Settings, check_rollback, limits};

fn record_of(head: &[u8]) -> RollbackRecord {
    // Sans état rangé, seule la génération 1 est acceptée ; un état rangé à
    // la génération 1 accepte toute génération suivante.
    check_rollback(None, head).unwrap_or_else(|_| {
        let first = check_rollback(None, &head_at(1, 99)).unwrap();
        check_rollback(Some(&first), head).unwrap()
    })
}

fn counter_with(record: &RollbackRecord) -> MemCounter {
    let mut counter = MemCounter::new();
    counter.store(record).unwrap();
    counter
}

#[test]
fn create_lock_reopen() {
    let open = fresh(1);
    assert_eq!(open.generation(), 1);
    assert_eq!(open.len(), 0);
    assert!(open.is_empty());
    assert_eq!(*open.settings(), Settings::DEFAULT);
    assert!(!open.settings().clipboard);
    let uuid = *open.vault_uuid();

    // Le dossier ne contient que `head`, durable, et le compteur le connaît.
    let mut names = Vec::new();
    open.store().list(&mut names, 8).unwrap();
    assert_eq!(names, [FileName::Head]);
    let head = open.store().read(&FileName::Head, 4096).unwrap();
    assert_eq!(open.counter().load().unwrap(), Some(record_of(&head)));

    let locked = open.lock();
    let durable = locked.store().after_crash(Crash::Lost);
    assert_eq!(durable.read(&FileName::Head, 4096).unwrap(), head);

    let open = locked.open(vsk(0), None).unwrap();
    assert_eq!(open.generation(), 1);
    assert_eq!(*open.vault_uuid(), uuid);
    assert!(open.is_empty());
}

#[test]
fn opening_counts_the_entries_of_the_catalogue() {
    let (head, name, file) = commun::head_with_note(4);
    let mut store = store_with(&head);
    store.write_new(&name, &file).unwrap();
    let open = Locked::new(store, MemCounter::new(), MemTickets::new())
        .open(vsk(0), None)
        .unwrap();
    assert_eq!(open.len(), 1);
    assert!(!open.is_empty());
    assert_eq!(
        format!("{open:?}"),
        "Open { generation: 1, entries: 1, .. }"
    );
}

#[test]
fn two_vaults_differ() {
    let (a, b) = (fresh(1), fresh(2));
    assert_ne!(a.vault_uuid(), b.vault_uuid());
}

#[test]
fn wrong_vsk_is_refused_and_locked_comes_back_intact() {
    let locked = fresh(1).lock();
    let operations = locked.store().operations();
    let before = locked.counter().load().unwrap();

    let (locked, error) = locked.open(vsk(1), None).unwrap_err();
    assert_eq!(error, VaultError::Format(FormatError::Authentication));
    assert_eq!(locked.store().operations(), operations);
    assert_eq!(locked.counter().load().unwrap(), before);

    // Une phrase sur un coffre ordinaire est refusée avant tout calcul.
    let (locked, error) = locked.open(vsk(0), Some(b"phrase de test")).unwrap_err();
    assert_eq!(error, VaultError::Format(FormatError::Passphrase));

    // Le même objet rouvre avec la bonne clé.
    assert_eq!(locked.open(vsk(0), None).unwrap().generation(), 1);
}

#[test]
fn counter_missing_on_a_later_generation() {
    let head = head_at(2, 7);
    let locked = Locked::new(store_with(&head), MemCounter::new(), MemTickets::new());
    let (locked, error) = locked.open(vsk(0), None).unwrap_err();
    assert_eq!(error, VaultError::Format(FormatError::CounterMissing));
    assert_eq!(locked.counter().load().unwrap(), None);

    // À la génération 1, l'absence d'état est acceptée, et l'état est rangé.
    let head = head_at(1, 7);
    let open = Locked::new(store_with(&head), MemCounter::new(), MemTickets::new())
        .open(vsk(0), None)
        .unwrap();
    assert_eq!(open.counter().load().unwrap(), Some(record_of(&head)));
}

#[test]
fn attaque_v12_ancien_head_refuse() {
    // Le compteur connaît la génération 3 ; le dossier est ramené à la 2.
    let (old, new) = (head_at(2, 7), head_at(3, 7));
    let counter = counter_with(&record_of(&new));
    let (locked, error) = Locked::new(store_with(&old), counter, MemTickets::new())
        .open(vsk(0), None)
        .unwrap_err();
    assert_eq!(error, VaultError::Format(FormatError::Rollback));
    assert_eq!(locked.counter().load().unwrap(), Some(record_of(&new)));
}

#[test]
fn attaque_v12_head_de_meme_generation_refuse() {
    // Même génération, autres octets (catalogue rescellé) : bifurcation.
    let (known, other) = (head_at(3, 7), head_at(3, 8));
    let (locked, error) = Locked::new(
        store_with(&other),
        counter_with(&record_of(&known)),
        MemTickets::new(),
    )
    .open(vsk(0), None)
    .unwrap_err();
    assert_eq!(error, VaultError::Format(FormatError::Forked));
    assert_eq!(locked.counter().load().unwrap(), Some(record_of(&known)));
}

#[test]
fn counter_catches_up_only_after_authentication() {
    let (old, new) = (head_at(2, 7), head_at(3, 7));
    let counter = counter_with(&record_of(&old));

    // Un `head` plus récent mais que la clé n'ouvre pas n'avance pas le
    // compteur : qui écrit dans le dossier ne peut pas le pousser.
    let locked = Locked::new(store_with(&new), counter, MemTickets::new());
    let (locked, error) = locked.open(vsk(9), None).unwrap_err();
    assert_eq!(error, VaultError::Format(FormatError::Authentication));
    assert_eq!(locked.counter().load().unwrap(), Some(record_of(&old)));

    // Ouvert pour de bon (coupure entre `head` et le compteur), il le rattrape.
    let open = locked.open(vsk(0), None).unwrap();
    assert_eq!(open.generation(), 3);
    assert_eq!(open.counter().load().unwrap(), Some(record_of(&new)));
}

#[test]
fn counter_failure_refuses_the_opening() {
    let locked = fresh(1).lock();
    let (store, mut counter, _) = locked.into_parts();
    counter.fail(true);
    let (locked, error) = Locked::new(store, counter, MemTickets::new())
        .open(vsk(0), None)
        .unwrap_err();
    assert_eq!(error, VaultError::Counter(CounterError));

    // Un compteur qui lit mais ne range pas : l'ouverture qui devait ranger
    // échoue aussi.
    let (_, counter, _) = locked.into_parts();
    let head = head_at(1, 7);
    let mut counter = WriteFails(counter);
    counter.0.fail(false);
    let (_, error) = Locked::new(store_with(&head), counter, MemTickets::new())
        .open(vsk(0), None)
        .unwrap_err();
    assert_eq!(error, VaultError::Counter(CounterError));
}

/// Compteur vide dont l'écriture échoue.
#[derive(Debug)]
struct WriteFails(MemCounter);

impl Counter for WriteFails {
    fn load(&self) -> Result<Option<RollbackRecord>, CounterError> {
        Ok(None)
    }
    fn store(&mut self, _: &RollbackRecord) -> Result<(), CounterError> {
        Err(CounterError)
    }
}

#[test]
fn opening_needs_a_head_within_bounds() {
    let (_, error) = Locked::new(MemStore::new(), MemCounter::new(), MemTickets::new())
        .open(vsk(0), None)
        .unwrap_err();
    assert_eq!(error, VaultError::Store(StoreError::NotFound));

    // Un `head` plus long que le format ne le permet n'est pas lu.
    let mut store = MemStore::new();
    let huge = vec![0u8; limits::MAX_HEAD_FILE + 1];
    store.write_new(&FileName::Head, &huge).unwrap();
    let (_, error) = Locked::new(store, MemCounter::new(), MemTickets::new())
        .open(vsk(0), None)
        .unwrap_err();
    assert_eq!(error, VaultError::Store(StoreError::TooLarge));

    // À la borne exacte il est lu, puis refusé par le format.
    let mut store = MemStore::new();
    store
        .write_new(&FileName::Head, &huge[..limits::MAX_HEAD_FILE])
        .unwrap();
    let (_, error) = Locked::new(store, MemCounter::new(), MemTickets::new())
        .open(vsk(0), None)
        .unwrap_err();
    assert_eq!(error, VaultError::Format(FormatError::BadMagic));
}

#[test]
fn head_bounds_follow_the_format() {
    assert_eq!(
        limits::MAX_HEAD_FILE,
        obsidienne_format::head::CATALOGUE_OFFSET + limits::MAX_CATALOGUE_PLAIN + 16
    );
    assert_eq!(
        limits::MAX_ENTRY_FILE,
        obsidienne_format::entry::HEADER_LEN + limits::MAX_ENTRY_PLAIN + 16
    );
}

#[test]
fn create_refuses_an_existing_vault() {
    let (mut store, counter, _) = fresh(1).lock().into_parts();
    let head = store.read(&FileName::Head, 4096).unwrap();
    let operations = store.operations();

    // Un `head` en place : refus, rien n'est touché.
    let error = create_in(&mut store, MemCounter::new()).unwrap_err();
    assert_eq!(error, VaultError::AlreadyExists);
    assert_eq!(store.operations(), operations);
    assert_eq!(store.read(&FileName::Head, 4096).unwrap(), head);

    // Un `head` vide compte aussi.
    let mut empty = MemStore::new();
    empty.write_new(&FileName::Head, b"").unwrap();
    assert_eq!(
        create_in(&mut empty, MemCounter::new()).unwrap_err(),
        VaultError::AlreadyExists
    );

    // Dossier vide mais compteur qui garde la trace d'un coffre : un coffre
    // neuf (génération 1) y serait pris pour un retour arrière.
    let mut blank = MemStore::new();
    let error = create_in(&mut blank, counter).unwrap_err();
    assert_eq!(error, VaultError::StaleCounter);
    assert_eq!(blank.operations(), 0);
}

/// Crée dans le dossier emprunté : le test le garde après un échec.
fn create_in(store: &mut MemStore, counter: MemCounter) -> Result<(), VaultError> {
    Locked::create(store, counter, MemTickets::new(), vsk(0), &mut TestRng(3)).map(|_| ())
}

#[test]
fn create_reports_storage_counter_and_random_failures() {
    // Stockage coupé dès la lecture.
    let mut cut = MemStore::new();
    cut.cut_after(0);
    cut.sync().unwrap_err();
    assert_eq!(
        create_in(&mut cut, MemCounter::new()).unwrap_err(),
        VaultError::Store(StoreError::Io)
    );

    let mut failing = MemCounter::new();
    failing.fail(true);
    assert_eq!(
        create_in(&mut MemStore::new(), failing).unwrap_err(),
        VaultError::Counter(CounterError)
    );

    let error = Locked::create(
        MemStore::new(),
        MemCounter::new(),
        MemTickets::new(),
        vsk(0),
        &mut NoRng,
    )
    .unwrap_err();
    assert_eq!(
        error,
        VaultError::Format(FormatError::Crypto(CryptoError::Random))
    );
}

#[test]
fn create_takes_over_an_interrupted_creation() {
    // Une création coupée avant la mise en place laisse `head.new` seul.
    let mut store = MemStore::new();
    store.write_new(&FileName::HeadNew, b"reste").unwrap();
    create_in(&mut store, MemCounter::new()).unwrap();
    let mut names = Vec::new();
    store.list(&mut names, 8).unwrap();
    assert_eq!(names, [FileName::Head]);
}

#[test]
fn creation_cut_anywhere_leaves_no_vault_or_a_whole_one() {
    let total = fresh(3).store().operations();
    assert_eq!(
        total, 4,
        "écrire, synchroniser, mettre en place, synchroniser"
    );
    for cut in 0..total {
        let mut store = MemStore::new();
        store.cut_after(cut);
        let mut counter = MemCounter::new();
        let error = Locked::create(
            &mut store,
            &mut counter,
            MemTickets::new(),
            vsk(0),
            &mut TestRng(3),
        )
        .unwrap_err();
        assert_eq!(error, VaultError::Store(StoreError::Io), "{cut}");
        // Le compteur n'est rangé qu'une fois `head` durable.
        assert_eq!(counter.load().unwrap(), None);
        for crash in [Crash::Kept, Crash::Lost, Crash::Torn] {
            let mut after = store.after_crash(crash);
            let opened = Locked::new(&mut after, MemCounter::new(), MemTickets::new())
                .open(vsk(0), None)
                .map(|open| (open.is_empty(), open.generation()))
                .map_err(|(_, error)| error);
            match opened {
                // Le coffre entier : il s'ouvre, vide, à la génération 1.
                Ok(state) => assert_eq!(state, (true, 1)),
                // Ou pas de coffre : la création peut reprendre.
                Err(error) => {
                    assert_eq!(
                        error,
                        VaultError::Store(StoreError::NotFound),
                        "{cut} {crash:?}"
                    );
                    create_in(&mut after, MemCounter::new()).unwrap();
                }
            }
        }
    }
}

#[test]
fn errors_and_states_show_no_secret() {
    let open = fresh(1);
    let shown = format!("{open:?}");
    assert_eq!(shown, "Open { generation: 1, entries: 0, .. }");
    let locked = open.lock();
    assert!(format!("{locked:?}").starts_with("Locked {"));
    for (error, text) in [
        (VaultError::AlreadyExists, "un coffre existe déjà"),
        (
            VaultError::StaleCounter,
            "le compteur garde la trace d'un autre coffre",
        ),
        (
            VaultError::Format(FormatError::Authentication),
            "format : Authentication",
        ),
        (
            VaultError::Store(StoreError::Io),
            "stockage : stockage indisponible",
        ),
        (VaultError::Counter(CounterError), "compteur indisponible"),
    ] {
        assert_eq!(error.to_string(), text);
    }
}
