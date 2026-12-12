//! Entrées (plan O.2, tâche 3) : créer, modifier sous une clé neuve,
//! révéler et supprimer sur ticket ; propriété contre un modèle.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation
)]

mod commun;

use std::collections::BTreeMap;

use commun::{
    FlakyCounter, FlakyStore, NoRng, T0, TestOpen, TestRng, delete, fresh, login, names, password,
    reveal, vsk,
};
use obsidienne_core::clock::Instant;
use obsidienne_core::counter::{Counter, MemCounter};
use obsidienne_core::entries::EntryDraft;
use obsidienne_core::store::{FileName, MemStore, Store, StoreError};
use obsidienne_core::ticket::{Action, MemTickets, ReauthTicket};
use obsidienne_core::vault::{Locked, Unsettled, VaultError};
use obsidienne_format::crypto::{CryptoError, Key32, RandomSource, SecretBytes, aead};
use obsidienne_format::{
    Catalogue, EntryBody, EntryId, FormatError, Kind, Link, Record, Settings, Text, check_rollback,
    entry, head, keys, limits,
};

fn file(id: EntryId, version: u64) -> FileName {
    FileName::Entry { id, version }
}

/// Clé d'entrée de l'enregistrement `id`, retrouvée par le format seul.
fn entry_key(open: &TestOpen, id: EntryId) -> [u8; 32] {
    let bytes = open.store().read(&FileName::Head, 1 << 20).unwrap();
    let opened = head::open(&bytes, &vsk(0), None).unwrap();
    let record = opened.catalogue.records.iter().find(|r| r.id == id);
    let key = entry::unwrap_entry_key(&opened.keys.wrap, open.vault_uuid(), record.unwrap());
    *key.unwrap().expose()
}

fn update(id: EntryId, title: &str, password: &[u8]) -> EntryDraft {
    EntryDraft {
        id: Some(id),
        ..login(title, password)
    }
}

#[test]
fn upsert_creates_version_one() {
    let mut open = fresh(1);
    let mut rng = TestRng(10);
    let id = open
        .upsert(login("Banque", b"mot de test 1"), 1_000, &mut rng)
        .unwrap();

    assert_eq!(open.len(), 1);
    assert_eq!(open.generation(), 2);
    let record = &open.records()[0];
    assert_eq!(
        (record.id, record.version, record.kind),
        (id, 1, Kind::Login)
    );
    assert_eq!((record.created, record.modified), (1_000, 1_000));
    assert_eq!(record.meta.title.as_str(), "Banque");

    // Le dossier : `head` et le fichier de l'entrée, durables ; le compteur
    // connaît ce `head`.
    assert_eq!(names(open.store()), [FileName::Head, file(id, 1)]);
    let durable = open
        .store()
        .after_crash(obsidienne_core::store::Crash::Lost);
    assert_eq!(names(&durable), [FileName::Head, file(id, 1)]);
    let head = open.store().read(&FileName::Head, 1 << 20).unwrap();
    let stored = open.counter().load().unwrap().unwrap();
    assert_eq!(stored.generation(), 2);
    assert_eq!(check_rollback(Some(&stored), &head).unwrap(), stored);

    assert_eq!(password(&mut open, id), b"mot de test 1");

    // Verrouillé puis rouvert, tout y est.
    let mut open = open.lock().open(vsk(0), None).unwrap();
    assert_eq!(open.records()[0].id, id);
    assert_eq!(password(&mut open, id), b"mot de test 1");
}

#[test]
fn upsert_writes_the_next_version_under_a_new_key() {
    let mut open = fresh(1);
    let mut rng = TestRng(10);
    let id = open
        .upsert(login("Banque", b"ancien"), 1_000, &mut rng)
        .unwrap();
    let old_key = entry_key(&open, id);

    assert_eq!(
        open.upsert(update(id, "Banque 2", b"nouveau"), 2_000, &mut rng),
        Ok(id)
    );
    let record = &open.records()[0];
    assert_eq!((open.len(), open.generation(), record.version), (1, 3, 2));
    assert_eq!((record.created, record.modified), (1_000, 2_000));
    assert_eq!(record.meta.title.as_str(), "Banque 2");
    assert_ne!(entry_key(&open, id), old_key);
    assert_eq!(password(&mut open, id), b"nouveau");
    // L'ancien fichier est effacé une fois le nouveau `head` en place.
    assert_eq!(names(open.store()), [FileName::Head, file(id, 2)]);

    // Une horloge qui recule ne met pas la modification avant la création.
    open.upsert(update(id, "Banque 3", b"encore"), 500, &mut rng)
        .unwrap();
    let record = &open.records()[0];
    assert_eq!(
        (record.version, record.created, record.modified),
        (3, 1_000, 1_000)
    );
}

#[test]
fn entries_stay_sorted_and_independent() {
    let mut open = fresh(1);
    let mut rng = TestRng(10);
    let mut ids = Vec::new();
    for n in 0..5u8 {
        ids.push(
            open.upsert(login("Site", &[b'a' + n; 9]), 1, &mut rng)
                .unwrap(),
        );
    }
    assert!(open.records().windows(2).all(|w| w[0].id < w[1].id));
    assert_eq!(open.len(), 5);
    for (n, id) in ids.iter().enumerate() {
        assert_eq!(password(&mut open, *id), [b'a' + n as u8; 9]);
    }
    // Modifier la troisième ne touche pas les autres.
    open.upsert(update(ids[2], "Site", b"change"), 2, &mut rng)
        .unwrap();
    assert_eq!(password(&mut open, ids[2]), b"change");
    assert_eq!(password(&mut open, ids[1]), [b'b'; 9]);
    assert_eq!(password(&mut open, ids[3]), [b'd'; 9]);
}

#[test]
fn links_and_tags_are_sorted_and_deduplicated() {
    let mut open = fresh(1);
    let mut rng = TestRng(10);
    let text = |s: &str| Text::new(s).unwrap();
    let mut draft = login("Forge", b"mot de test 2");
    draft.meta.links = vec![
        Link::Web(text("https://forge.example")),
        Link::App(text("org.example.forge")),
        Link::Web(text("https://forge.example")),
    ];
    draft.meta.tags = vec![text("travail"), text("code"), text("travail")];
    let links = vec![
        Link::App(text("org.example.forge")),
        Link::Web(text("https://forge.example")),
    ];
    let id = open.upsert(draft, 1, &mut rng).unwrap();
    assert_eq!(open.records()[0].meta.links, links);
    assert_eq!(open.records()[0].meta.tags, [text("code"), text("travail")]);

    // Une modification qui garde les liens (dans un autre ordre) passe.
    let mut same = update(id, "Forge", b"mot de test 3");
    same.meta.links = links.iter().rev().cloned().collect();
    open.upsert(same, 2, &mut rng).unwrap();
    assert_eq!(open.records()[0].meta.links, links);

    // Changer les liens n'est pas une modification : rien n'est écrit.
    let operations = open.store().operations();
    for changed in [Vec::new(), vec![Link::App(text("org.example.autre"))]] {
        let mut draft = update(id, "Forge", b"mot de test 4");
        draft.meta.links = changed;
        assert_eq!(
            open.upsert(draft, 3, &mut rng),
            Err(VaultError::ReauthRequired)
        );
    }
    assert_eq!(open.store().operations(), operations);
    assert_eq!((open.generation(), open.records()[0].version), (3, 2));
}

#[test]
fn upsert_refuses_before_writing() {
    let mut open = fresh(1);
    let mut rng = TestRng(10);
    let id = open
        .upsert(login("Banque", b"mot de test 1"), 1, &mut rng)
        .unwrap();
    let operations = open.store().operations();

    // Entrée inconnue.
    let unknown = update([9; 16], "Banque", b"x");
    assert_eq!(open.upsert(unknown, 2, &mut rng), Err(VaultError::NoEntry));
    // Corps qui ne va pas à son genre : une note sans texte.
    let mut note = login("Note", b"x");
    note.kind = Kind::Note;
    assert_eq!(
        open.upsert(note, 2, &mut rng),
        Err(VaultError::Format(FormatError::KindMismatch))
    );
    // Mot de passe au-delà du plafond.
    let long = update(id, "Banque", &vec![b'a'; limits::MAX_PASSWORD + 1]);
    assert_eq!(
        open.upsert(long, 2, &mut rng),
        Err(VaultError::Format(FormatError::TooLong))
    );
    // Aléa refusé, pour une création comme pour une modification.
    for draft in [login("Autre", b"x"), update(id, "Banque", b"x")] {
        assert_eq!(
            open.upsert(draft, 2, &mut NoRng),
            Err(VaultError::Format(FormatError::Crypto(CryptoError::Random)))
        );
    }
    assert_eq!(open.store().operations(), operations);
    assert_eq!((open.generation(), open.len()), (2, 1));
    assert_eq!(password(&mut open, id), b"mot de test 1");
}

/// Tirages qui rendent toujours le même identifiant ; nonces et clés
/// viennent d'un vrai générateur.
struct SameId(TestRng);

impl RandomSource for SameId {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), CryptoError> {
        out.fill(0x42);
        Ok(())
    }

    fn nonce(&mut self) -> Result<aead::Nonce, CryptoError> {
        self.0.nonce()
    }

    fn key(&mut self) -> Result<Key32, CryptoError> {
        self.0.key()
    }
}

#[test]
fn an_identifier_drawn_twice_is_refused() {
    let mut open = fresh(1);
    let mut rng = SameId(TestRng(10));
    let id = open
        .upsert(login("Un", b"mot de test 1"), 1, &mut rng)
        .unwrap();
    assert_eq!(id, [0x42; 16]);
    // Le même identifiant tiré une seconde fois : la source est défaillante.
    assert_eq!(
        open.upsert(login("Deux", b"mot de test 2"), 1, &mut rng),
        Err(VaultError::Format(FormatError::Crypto(CryptoError::Random)))
    );
    assert_eq!((open.len(), open.records()[0].id), (1, id));
    assert_eq!(names(open.store()), [FileName::Head, file(id, 1)]);
}

#[test]
fn delete_needs_a_ticket_for_this_entry() {
    let mut open = fresh(1);
    let mut rng = TestRng(10);
    let id = open
        .upsert(login("Banque", b"mot de test 1"), 1, &mut rng)
        .unwrap();
    let other = open
        .upsert(login("Courriel", b"mot de test 2"), 1, &mut rng)
        .unwrap();
    let operations = open.store().operations();
    let late = Instant::from_millis(31_001);

    let forged = ReauthTicket::from_bytes([0x5a; 32]);
    let for_reveal = open.tickets_mut().issue(Action::Reveal(id), T0);
    let for_other = open.tickets_mut().issue(Action::Delete(other), T0);
    let expired = open.tickets_mut().issue(Action::Delete(id), T0);
    for (ticket, now) in [
        (forged, T0),
        (for_reveal, T0),
        (for_other, T0),
        (expired, late),
    ] {
        assert_eq!(
            open.delete(ticket, id, now, &mut rng),
            Err(VaultError::ReauthRequired)
        );
    }
    assert_eq!(open.store().operations(), operations);
    assert_eq!(open.len(), 2);

    // Un ticket valide, présenté une fois.
    let ticket = open.tickets_mut().issue(Action::Delete(id), T0);
    let again = ReauthTicket::from_bytes(*ticket.bytes());
    assert_eq!(open.delete(ticket, id, T0, &mut rng), Ok(()));
    assert_eq!(
        open.delete(again, id, T0, &mut rng),
        Err(VaultError::ReauthRequired)
    );
    assert_eq!((open.len(), open.generation()), (1, 4));
    assert_eq!(open.records()[0].id, other);
    assert_eq!(names(open.store()), [FileName::Head, file(other, 1)]);
    assert_eq!(open.counter().load().unwrap().unwrap().generation(), 4);

    // Avec un ticket valide, une entrée inconnue est dite inconnue.
    assert_eq!(delete(&mut open, id, &mut rng), Err(VaultError::NoEntry));
    assert_eq!(reveal(&mut open, id).unwrap_err(), VaultError::NoEntry);
    assert_eq!(
        delete(&mut open, other, &mut NoRng).unwrap_err(),
        VaultError::Format(FormatError::Crypto(CryptoError::Random))
    );
    assert_eq!(open.len(), 1);
}

#[test]
fn reveal_needs_a_ticket_for_this_entry() {
    let mut open = fresh(1);
    let mut rng = TestRng(10);
    let id = open
        .upsert(login("Banque", b"mot de test 1"), 1, &mut rng)
        .unwrap();
    let forged = ReauthTicket::from_bytes([0x5a; 32]);
    let for_delete = open.tickets_mut().issue(Action::Delete(id), T0);
    let for_other = open.tickets_mut().issue(Action::Reveal([9; 16]), T0);
    for ticket in [forged, for_delete, for_other] {
        assert_eq!(
            open.reveal(ticket, id, T0).unwrap_err(),
            VaultError::ReauthRequired
        );
    }
    let expired = open.tickets_mut().issue(Action::Reveal(id), T0);
    let late = Instant::from_millis(31_001);
    assert_eq!(
        open.reveal(expired, id, late).unwrap_err(),
        VaultError::ReauthRequired
    );
}

type Flaky = obsidienne_core::vault::Open<FlakyStore, FlakyCounter, MemTickets>;

fn flaky() -> (Flaky, EntryId, TestRng) {
    let mut rng = TestRng(20);
    let mut open = Locked::create(
        FlakyStore::default(),
        FlakyCounter::default(),
        MemTickets::new(),
        vsk(0),
        &mut rng,
    )
    .unwrap();
    let id = open
        .upsert(login("Banque", b"ancien"), 1, &mut rng)
        .unwrap();
    (open, id, rng)
}

#[test]
fn a_write_that_fails_before_the_rename_changes_nothing() {
    // Opérations d'une modification : fichier, `head.new`, synchronisation,
    // renommage. L'échec de chacune laisse l'ancienne génération, et la
    // même modification, reprise, passe (les restes sont remplacés).
    for failing in 1..=4 {
        let (mut open, id, mut rng) = flaky();
        open.store().fail_nth(failing);
        assert_eq!(
            open.upsert(update(id, "Banque", b"nouveau"), 2, &mut rng),
            Err(VaultError::Store(StoreError::Io)),
            "{failing}"
        );
        assert_eq!((open.generation(), open.records()[0].version), (2, 1));
        assert_eq!(
            open.counter().inner.load().unwrap().unwrap().generation(),
            2
        );
        assert_eq!(password(&mut open, id), b"ancien");

        assert_eq!(
            open.upsert(update(id, "Banque", b"nouveau"), 2, &mut rng),
            Ok(id)
        );
        assert_eq!((open.generation(), open.records()[0].version), (3, 2));
        assert_eq!(password(&mut open, id), b"nouveau");
        assert_eq!(names(open.store()), [FileName::Head, file(id, 2)]);
    }
}

#[test]
fn a_write_in_place_but_not_synchronised_is_unsettled() {
    let (mut open, id, mut rng) = flaky();
    open.store().fail_nth(5);
    assert_eq!(
        open.upsert(update(id, "Banque", b"nouveau"), 2, &mut rng),
        Err(VaultError::Unsettled(Unsettled::NotDurable))
    );
    // Le moteur reflète le dossier : la nouvelle génération est en place,
    // mais le compteur n'a pas été avancé.
    assert_eq!((open.generation(), open.records()[0].version), (3, 2));
    assert_eq!(password(&mut open, id), b"nouveau");
    assert_eq!(
        open.counter().inner.load().unwrap().unwrap().generation(),
        2
    );
    // L'ancien fichier n'a pas été effacé : tant que le renommage n'est pas
    // durable, une panne peut rendre le `head` qui le cite.
    assert_eq!(
        names(open.store()),
        [FileName::Head, file(id, 1), file(id, 2)]
    );
    // L'écriture suivante remet tout d'aplomb ; le reste attend l'ouverture.
    open.upsert(update(id, "Banque", b"dernier"), 3, &mut rng)
        .unwrap();
    assert_eq!(
        open.counter().inner.load().unwrap().unwrap().generation(),
        4
    );
    assert_eq!(
        names(open.store()),
        [FileName::Head, file(id, 1), file(id, 3)]
    );
}

#[test]
fn a_write_whose_counter_fails_is_unsettled() {
    let (mut open, id, mut rng) = flaky();
    open.counter().failing.set(true);
    assert_eq!(
        open.upsert(update(id, "Banque", b"nouveau"), 2, &mut rng),
        Err(VaultError::Unsettled(Unsettled::CounterBehind))
    );
    assert_eq!((open.generation(), open.records()[0].version), (3, 2));
    assert_eq!(
        open.counter().inner.load().unwrap().unwrap().generation(),
        2
    );

    // Compteur rétabli : l'écriture suivante le rattrape ; le fichier
    // laissé par l'écriture inachevée reste jusqu'à l'ouverture suivante.
    open.counter().failing.set(false);
    assert_eq!(delete(&mut open, id, &mut rng), Ok(()));
    assert_eq!(
        open.counter().inner.load().unwrap().unwrap().generation(),
        4
    );
    assert_eq!(names(open.store()), [FileName::Head, file(id, 1)]);
}

#[test]
fn a_leftover_file_does_not_fail_the_write() {
    let (mut open, id, mut rng) = flaky();
    // La sixième opération est l'effacement de l'ancien fichier.
    open.store().fail_nth(6);
    assert_eq!(
        open.upsert(update(id, "Banque", b"nouveau"), 2, &mut rng),
        Ok(id)
    );
    assert_eq!(
        names(open.store()),
        [FileName::Head, file(id, 1), file(id, 2)]
    );
    assert_eq!(
        open.counter().inner.load().unwrap().unwrap().generation(),
        3
    );
}

/// Coffre dont le catalogue cite `count` entrées factices (fichiers
/// absents), fabriqué par le format : remplir un coffre entrée par entrée
/// réécrirait le catalogue entier à chaque fois.
fn crowded(count: usize) -> TestOpen {
    let mut rng = TestRng(30);
    let created = head::create(&vsk(0), None, &mut rng).unwrap();
    let keys = keys::derive(&created.vk, &created.header.vault_uuid).unwrap();
    let records = (1..=count as u64)
        .map(|n| {
            let mut id = [0u8; 16];
            id[8..].copy_from_slice(&n.to_be_bytes());
            Record {
                id,
                version: 1,
                digest: [0; 32],
                ek_nonce: [0; 24],
                ek_sealed: [0; 48],
                kind: Kind::Login,
                created: 1,
                modified: 1,
                meta: login("t", b"p").meta,
            }
        })
        .collect();
    let catalogue = Catalogue {
        settings: Settings::DEFAULT,
        records,
    };
    let head = head::seal(
        &created.header,
        &created.wraps,
        &keys.catalogue,
        &catalogue,
        &mut rng,
    )
    .unwrap();
    Locked::new(
        commun::store_with(&head),
        MemCounter::new(),
        MemTickets::new(),
    )
    .open(vsk(0), None)
    .unwrap()
}

#[test]
#[cfg_attr(miri, ignore = "catalogue de 4 096 entrées : trop long sous Miri")]
fn a_vault_holds_max_entries_and_no_more() {
    let mut open = crowded(limits::MAX_ENTRIES - 1);
    let mut rng = TestRng(10);
    let id = open.upsert(login("t", b"p"), 1, &mut rng).unwrap();
    assert_eq!(open.len(), limits::MAX_ENTRIES);
    let operations = open.store().operations();
    assert_eq!(
        open.upsert(login("t", b"p"), 1, &mut rng),
        Err(VaultError::Format(FormatError::TooMany))
    );
    assert_eq!(open.store().operations(), operations);
    // Une modification et une suppression passent encore.
    open.upsert(update(id, "u", b"q"), 2, &mut rng).unwrap();
    assert_eq!(password(&mut open, id), b"q");
    delete(&mut open, id, &mut rng).unwrap();
    assert_eq!(open.len(), limits::MAX_ENTRIES - 1);
}

#[test]
fn errors_name_what_happened() {
    for (error, text) in [
        (VaultError::NoEntry, "entrée inconnue"),
        (VaultError::ReauthRequired, "réauthentification exigée"),
        (
            VaultError::Unsettled(Unsettled::NotDurable),
            "changement en place, pas encore durable",
        ),
        (
            VaultError::Unsettled(Unsettled::CounterBehind),
            "changement en place, compteur anti-retour en retard",
        ),
    ] {
        assert_eq!(error.to_string(), text);
    }
}

/// Ce que le modèle retient d'une entrée.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Model {
    version: u64,
    title: String,
    password: Vec<u8>,
    created: u64,
    modified: u64,
}

/// Compare le coffre au modèle : mêmes entrées, mêmes versions, mêmes
/// secrets, et un dossier qui ne contient que ce que le catalogue cite.
fn check(open: &mut TestOpen, model: &BTreeMap<EntryId, Model>) {
    assert_eq!(open.len(), model.len());
    let mut files = vec![FileName::Head];
    let seen: Vec<(EntryId, Model)> = open
        .records()
        .iter()
        .map(|r| {
            let entry = Model {
                version: r.version,
                title: r.meta.title.as_str().to_owned(),
                password: Vec::new(),
                created: r.created,
                modified: r.modified,
            };
            (r.id, entry)
        })
        .collect();
    for ((id, mut entry), (expected_id, expected)) in seen.into_iter().zip(model) {
        entry.password = password(open, id);
        assert_eq!((&id, &entry), (expected_id, expected));
        files.push(file(id, entry.version));
    }
    assert_eq!(names(open.store()), files);
}

/// Une suite d'opérations tirées de `seed`, comparée au modèle à la fin de
/// la suite, puis après verrouillage et réouverture.
fn sequence(seed: u64) {
    let mut rng = TestRng(seed);
    let mut pick = commun::TestRng(seed ^ 0x5eed);
    let mut draw = |bound: u64| {
        let mut b = [0u8; 8];
        pick.fill(&mut b).unwrap();
        u64::from_le_bytes(b) % bound
    };
    let mut open = Locked::create(
        MemStore::new(),
        MemCounter::new(),
        MemTickets::new(),
        vsk(0),
        &mut rng,
    )
    .unwrap();
    let mut model: BTreeMap<EntryId, Model> = BTreeMap::new();
    let mut writes = 0;
    let steps = 2 + draw(10);
    for step in 0..steps {
        let utc = 1_000 + draw(50);
        let existing = (!model.is_empty())
            .then(|| *model.keys().nth(draw(model.len() as u64) as usize).unwrap());
        let title = format!("titre {seed} {step}");
        let secret = format!("mot de test {seed} {step}").into_bytes();
        writes += 1;
        match (draw(6), existing) {
            (0 | 1, _) | (_, None) => {
                let id = open.upsert(login(&title, &secret), utc, &mut rng).unwrap();
                let entry = Model {
                    version: 1,
                    title,
                    password: secret,
                    created: utc,
                    modified: utc,
                };
                assert!(model.insert(id, entry).is_none());
            }
            (2 | 3, Some(id)) => {
                open.upsert(update(id, &title, &secret), utc, &mut rng)
                    .unwrap();
                let entry = model.get_mut(&id).unwrap();
                entry.version += 1;
                entry.title = title;
                entry.password = secret;
                entry.modified = utc.max(entry.created);
            }
            (4, Some(id)) => {
                delete(&mut open, id, &mut rng).unwrap();
                model.remove(&id);
            }
            (_, Some(_)) => {
                // Verrouiller et rouvrir n'écrit rien.
                writes -= 1;
                open = open.lock().open(vsk(0), None).unwrap();
            }
        }
        assert_eq!(open.generation(), 1 + writes);
    }
    check(&mut open, &model);
    let mut open = open.lock().open(vsk(0), None).unwrap();
    check(&mut open, &model);
}

#[test]
fn engine_matches_a_model_over_ten_thousand_sequences() {
    let sequences = if cfg!(miri) { 1 } else { 10_000 };
    for seed in 0..sequences {
        sequence(seed);
    }
}

#[test]
fn drafts_do_not_show_their_secrets() {
    let shown = format!("{:?}", login("Banque", b"mot de test 1"));
    assert!(!shown.contains("mot de test"), "{shown}");
    assert!(!shown.contains("Banque"), "{shown}");
    let _ = (EntryBody::default(), SecretBytes::copy_of(b""));
}
