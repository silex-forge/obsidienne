//! Réauthentification (plan O.2, tâche 7 ; attaque V10) : révéler,
//! supprimer, lier et régler exigent un ticket émis pour **cette** action sur
//! **cette** entrée.

#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

mod commun;

use commun::{T0, TestOpen, TestRng, fresh, login, names, password};
use obsidienne_core::binding::{AppId, Requester};
use obsidienne_core::clock::Instant;
use obsidienne_core::ticket::{Action, ReauthTicket};
use obsidienne_core::vault::VaultError;
use obsidienne_format::crypto::RandomSource;
use obsidienne_format::{EntryId, FormatError, Link, Settings, Text, limits};

fn app_link(id: &str) -> Link {
    Link::App(Text::new(id).unwrap())
}

fn app(id: &str) -> Requester {
    Requester::App(AppId::new(id).unwrap())
}

/// Coffre à deux entrées, la première liée à une application.
fn vault() -> (TestOpen, EntryId, EntryId) {
    let mut open = fresh(1);
    let mut rng = TestRng(70);
    let mut first = login("Courriel", b"mot de test courriel");
    first.meta.links = vec![app_link("org.example.courriel")];
    let first = open.upsert(first, 10, &mut rng).unwrap();
    let second = open
        .upsert(login("Banque", b"mot de test banque"), 10, &mut rng)
        .unwrap();
    (open, first, second)
}

/// Les trois actions, chacune avec le ticket présenté.
fn attempt(
    open: &mut TestOpen,
    action: Action,
    ticket: ReauthTicket,
    now: Instant,
    rng: &mut dyn RandomSource,
) -> Result<(), VaultError> {
    match action {
        Action::Configure => {
            let allowed = Settings {
                clipboard: true,
                ..Settings::DEFAULT
            };
            open.configure(ticket, allowed, now, rng)
        }
        Action::Reveal(id) => open.reveal(ticket, id, now).map(drop),
        Action::Delete(id) => open.delete(ticket, id, now, rng),
        Action::Bind(id) => open.bind(
            ticket,
            id,
            vec![app_link("org.example.autre")],
            now,
            20,
            rng,
        ),
    }
}

#[test]
fn attaque_v10_reveler_sans_reauth() {
    let (mut open, first, second) = vault();
    let mut rng = TestRng(71);
    let operations = open.store().operations();
    let generation = open.generation();

    for action in [
        Action::Reveal(first),
        Action::Delete(first),
        Action::Bind(first),
        Action::Configure,
    ] {
        // Jamais émis.
        let forged = ReauthTicket::from_bytes([0x5a; 32]);
        // Émis pour une autre action sur la même entrée, ou pour la même
        // action sur une autre entrée.
        let others = [
            Action::Reveal(first),
            Action::Delete(first),
            Action::Bind(first),
            Action::Reveal(second),
            Action::Delete(second),
            Action::Bind(second),
            Action::Configure,
        ];
        let mut refused = vec![(forged, T0)];
        for other in others.into_iter().filter(|other| *other != action) {
            refused.push((open.tickets_mut().issue(other, T0), T0));
        }
        // Expiré : 30 s et une milliseconde.
        refused.push((
            open.tickets_mut().issue(action, T0),
            Instant::from_millis(31_001),
        ));
        for (ticket, now) in refused {
            assert_eq!(
                attempt(&mut open, action, ticket, now, &mut rng),
                Err(VaultError::ReauthRequired),
                "{action:?}"
            );
        }
        // Un consentement à remettre n'est pas une réauthentification.
        let consent = open
            .tickets_mut()
            .issue_consent(app("org.example.courriel"), first, T0);
        let disguised = ReauthTicket::from_bytes(*consent.bytes());
        assert_eq!(
            attempt(&mut open, action, disguised, T0, &mut rng),
            Err(VaultError::ReauthRequired)
        );
    }
    // Rien n'a été lu ni écrit, rien n'a changé.
    assert_eq!(open.store().operations(), operations);
    assert_eq!(open.generation(), generation);
    assert_eq!(open.len(), 2);
    assert_eq!(open.candidates(&app("org.example.courriel")).len(), 1);
    assert_eq!(open.candidates(&app("org.example.autre")).len(), 0);
    assert_eq!(*open.settings(), Settings::DEFAULT);

    // Réemployé : la première présentation vaut, la seconde non.
    for action in [
        Action::Reveal(first),
        Action::Bind(first),
        Action::Configure,
        Action::Delete(first),
    ] {
        let ticket = open.tickets_mut().issue(action, T0);
        let again = ReauthTicket::from_bytes(*ticket.bytes());
        assert_eq!(attempt(&mut open, action, ticket, T0, &mut rng), Ok(()));
        assert_eq!(
            attempt(&mut open, action, again, T0, &mut rng),
            Err(VaultError::ReauthRequired)
        );
    }
    assert_eq!(open.len(), 1);
    assert!(open.settings().clipboard);
}

#[test]
fn bind_replaces_the_links_without_rewriting_the_entry() {
    let (mut open, first, second) = vault();
    let mut rng = TestRng(72);
    let files = names(open.store());
    let generation = open.generation();

    let ticket = open.tickets_mut().issue(Action::Bind(first), T0);
    let links = vec![
        app_link("org.example.nouveau"),
        app_link("org.example.autre"),
        app_link("org.example.nouveau"),
    ];
    open.bind(ticket, first, links, T0, 20, &mut rng).unwrap();

    // Triés, sans doublon ; l'ancien lien ne vaut plus.
    let record = open.records().iter().find(|r| r.id == first).unwrap();
    assert_eq!(
        record.meta.links,
        [
            app_link("org.example.autre"),
            app_link("org.example.nouveau")
        ]
    );
    assert_eq!(
        (record.version, record.created, record.modified),
        (1, 10, 20)
    );
    assert_eq!(open.candidates(&app("org.example.courriel")).len(), 0);
    assert_eq!(open.candidates(&app("org.example.nouveau")).len(), 1);
    // Seul `head` a été réécrit : mêmes fichiers, génération suivante.
    assert_eq!(names(open.store()), files);
    assert_eq!(open.generation(), generation + 1);
    // L'autre entrée n'a pas bougé, et le changement survit à la réouverture.
    let other = open.records().iter().find(|r| r.id == second).unwrap();
    assert!(other.meta.links.is_empty() && other.modified == 10);
    let mut open = open.lock().open(commun::vsk(0), None).unwrap();
    assert_eq!(open.candidates(&app("org.example.nouveau")).len(), 1);
    assert_eq!(password(&mut open, first), b"mot de test courriel");

    // Délier : une liste vide. Une horloge qui recule ne fait pas passer la
    // date de modification sous celle de création.
    let ticket = open.tickets_mut().issue(Action::Bind(first), T0);
    open.bind(ticket, first, Vec::new(), T0, 5, &mut rng)
        .unwrap();
    let record = open.records().iter().find(|r| r.id == first).unwrap();
    assert!(record.meta.links.is_empty());
    assert_eq!(record.modified, 10);
}

#[test]
fn bind_refuses_before_writing() {
    let (mut open, first, _) = vault();
    let mut rng = TestRng(73);
    let operations = open.store().operations();
    let mut bind = |open: &mut TestOpen, id: EntryId, links: Vec<Link>| {
        let ticket = open.tickets_mut().issue(Action::Bind(id), T0);
        open.bind(ticket, id, links, T0, 20, &mut rng)
    };

    // Une identité locale n'est pas une cible.
    assert_eq!(
        bind(&mut open, first, vec![app_link("local.3f2a9c")]),
        Err(VaultError::LocalTarget)
    );
    // Entrée inconnue, avec un ticket valide pour elle.
    assert_eq!(
        bind(&mut open, [9; 16], Vec::new()),
        Err(VaultError::NoEntry)
    );
    // Trop de liens : la règle du format, avant toute écriture.
    let many = (0..=limits::MAX_LINKS)
        .map(|n| app_link(&format!("org.example.app{n}")))
        .collect();
    assert_eq!(
        bind(&mut open, first, many),
        Err(VaultError::Format(FormatError::TooMany))
    );
    assert_eq!(open.store().operations(), operations);
    assert_eq!(open.candidates(&app("org.example.courriel")).len(), 1);

    // La voie sans ticket reste fermée : `upsert` ne change pas les liens.
    let mut draft = login("Courriel", b"mot de test courriel");
    draft.id = Some(first);
    draft.meta.links = vec![app_link("org.example.autre")];
    assert_eq!(
        open.upsert(draft, 20, &mut rng),
        Err(VaultError::ReauthRequired)
    );
}
