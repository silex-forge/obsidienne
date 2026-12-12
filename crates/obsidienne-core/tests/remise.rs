//! Remise sur ticket de consentement (plan O.2, tâche 6 ; attaques V1 et
//! V2).

#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

mod commun;

use commun::{T0, TestOpen, TestRng, fresh, login};
use obsidienne_core::binding::{AppId, Requester, WebOrigin};
use obsidienne_core::clock::Instant;
use obsidienne_core::fill::{Candidate, FieldSet};
use obsidienne_core::store::{FileName, Store};
use obsidienne_core::ticket::{Action, ConsentTicket, MemTickets, TicketError, TicketVerifier};
use obsidienne_core::vault::VaultError;
use obsidienne_format::{EntryId, FormatError, Link, Text};

const BOTH: FieldSet = FieldSet {
    username: true,
    password: true,
};

fn text(s: &str) -> Text {
    Text::new(s).unwrap()
}

fn app(id: &str) -> Requester {
    Requester::App(AppId::new(id).unwrap())
}

fn page(origin: &str) -> Requester {
    Requester::Browser {
        app: AppId::new("org.example.navigateur").unwrap(),
        origin: WebOrigin::new(origin).unwrap(),
    }
}

/// Coffre à trois entrées : la banque (liée à son site), le courriel (lié
/// à son application, avec un identifiant), une note sans lien.
fn vault() -> (TestOpen, EntryId, EntryId, EntryId) {
    let mut open = fresh(1);
    let mut rng = TestRng(50);
    let mut bank = login("Banque", b"mot de test banque");
    bank.meta.links = vec![Link::Web(text("https://banque.example"))];
    let mut mail = login("Courriel", b"mot de test courriel");
    mail.meta.username = Some(text("camille.martin"));
    mail.meta.links = vec![Link::App(text("org.example.courriel"))];
    let bank = open.upsert(bank, 1, &mut rng).unwrap();
    let mail = open.upsert(mail, 1, &mut rng).unwrap();
    let free = open
        .upsert(login("Sans lien", b"mot de test libre"), 1, &mut rng)
        .unwrap();
    (open, bank, mail, free)
}

fn consent(open: &mut TestOpen, who: Requester, entry: EntryId) -> ConsentTicket {
    open.tickets_mut().issue_consent(who, entry, T0)
}

#[test]
fn candidates_show_only_title_and_username_of_bound_entries() {
    let (open, bank, mail, _) = vault();
    assert_eq!(
        open.candidates(&app("org.example.courriel")),
        [Candidate {
            id: mail,
            title: text("Courriel"),
            username: Some(text("camille.martin")),
        }]
    );
    assert_eq!(
        open.candidates(&page("https://banque.example")),
        [Candidate {
            id: bank,
            title: text("Banque"),
            username: None,
        }]
    );
    // Une entrée sans lien n'est candidate pour personne.
    assert_eq!(open.candidates(&app("org.example.autre")), []);
}

#[test]
fn release_hands_over_the_requested_fields_once() {
    let (mut open, bank, mail, _) = vault();
    let ticket = consent(&mut open, app("org.example.courriel"), mail);
    let bundle = open.release(ticket, mail, BOTH, T0).unwrap();
    assert_eq!(bundle.username, Some(text("camille.martin")));
    assert_eq!(
        bundle.password.as_ref().unwrap().expose(),
        b"mot de test courriel"
    );
    assert_eq!(
        format!("{bundle:?}"),
        "SecretBundle { username: Some(Text(14 octets)), password: Some(SecretBytes(20 octets)) }"
    );

    // Seulement ce qui est demandé.
    let only_password = FieldSet {
        username: false,
        password: true,
    };
    let ticket = consent(&mut open, app("org.example.courriel"), mail);
    let bundle = open.release(ticket, mail, only_password, T0).unwrap();
    assert!(bundle.username.is_none() && bundle.password.is_some());
    let only_username = FieldSet {
        username: true,
        password: false,
    };
    let ticket = consent(&mut open, app("org.example.courriel"), mail);
    let bundle = open.release(ticket, mail, only_username, T0).unwrap();
    assert!(bundle.username.is_some() && bundle.password.is_none());

    // Une page, pour son origine exacte ; pas d'identifiant : rien à rendre.
    let ticket = consent(&mut open, page("https://banque.example"), bank);
    let bundle = open.release(ticket, bank, BOTH, T0).unwrap();
    assert_eq!(bundle.username, None);
    assert_eq!(bundle.password.unwrap().expose(), b"mot de test banque");
}

#[test]
fn attaque_v1_demande_sans_ticket() {
    let (mut open, bank, mail, _) = vault();
    let who = || app("org.example.courriel");
    let operations = open.store().operations();

    // Jamais émis.
    let forged = ConsentTicket::from_bytes([0x5a; 32]);
    assert_eq!(
        open.release(forged, mail, BOTH, T0).unwrap_err(),
        VaultError::BadTicket
    );
    // Réemployé.
    let ticket = consent(&mut open, who(), mail);
    let again = ConsentTicket::from_bytes(*ticket.bytes());
    open.release(ticket, mail, BOTH, T0).unwrap();
    assert_eq!(
        open.release(again, mail, BOTH, T0).unwrap_err(),
        VaultError::BadTicket
    );
    // Expiré : 30 s et une milliseconde.
    let ticket = consent(&mut open, who(), mail);
    let late = Instant::from_millis(31_001);
    assert_eq!(
        open.release(ticket, mail, BOTH, late).unwrap_err(),
        VaultError::BadTicket
    );
    // À 30 s exactement, il vaut encore.
    let ticket = consent(&mut open, who(), mail);
    assert!(
        open.release(ticket, mail, BOTH, Instant::from_millis(31_000))
            .is_ok()
    );
    // Lié à une autre entrée.
    let ticket = consent(&mut open, who(), mail);
    assert_eq!(
        open.release(ticket, bank, BOTH, T0).unwrap_err(),
        VaultError::BadTicket
    );
    // Un ticket de réauthentification n'est pas un consentement.
    let reauth = open.tickets_mut().issue(Action::Reveal(mail), T0);
    let disguised = ConsentTicket::from_bytes(*reauth.bytes());
    assert_eq!(
        open.release(disguised, mail, BOTH, T0).unwrap_err(),
        VaultError::BadTicket
    );

    assert_eq!(open.store().operations(), operations);
    assert_eq!(
        VaultError::BadTicket.to_string(),
        "ticket de consentement refusé"
    );
}

#[test]
fn attaque_v2_identite_etrangere() {
    let (mut open, bank, mail, free) = vault();
    // L'utilisateur a consenti, mais à une application qui n'est pas liée à
    // l'entrée : elle n'est pas candidate, et la remise est refusée.
    for (who, entry) in [
        (app("org.example.autre"), mail),
        (app("org.example.courriel"), bank),
        (page("https://banque.example"), mail),
        (page("https://banque.example.evil.test"), bank),
        (page("http://banque.example"), bank),
        (app("org.example.navigateur"), bank),
        (app("org.example.courriel"), free),
    ] {
        assert!(open.candidates(&who).iter().all(|c| c.id != entry));
        let ticket = consent(&mut open, who.clone(), entry);
        assert_eq!(
            open.release(ticket, entry, BOTH, T0).unwrap_err(),
            VaultError::NotBound,
            "{who:?}"
        );
    }
    assert_eq!(
        VaultError::NotBound.to_string(),
        "entrée non liée au demandeur"
    );

    // Une entrée disparue, avec un ticket valide.
    let ticket = consent(&mut open, app("org.example.courriel"), [9; 16]);
    assert_eq!(
        open.release(ticket, [9; 16], BOTH, T0).unwrap_err(),
        VaultError::NoEntry
    );
}

#[test]
fn release_refuses_a_swapped_or_missing_file() {
    // Le fichier de l'entrée remplacé par celui d'une autre : l'empreinte
    // de l'enregistrement l'arrête avant tout déchiffrement.
    let (open, bank, mail, _) = vault();
    let (mut store, counter, tickets) = open.lock().into_parts();
    let name = |id| FileName::Entry { id, version: 1 };
    let other = store.read(&name(bank), 1 << 20).unwrap();
    store.remove(&name(mail)).unwrap();
    let mut open = obsidienne_core::vault::Locked::new(store.clone(), counter, tickets)
        .open(commun::vsk(0), None)
        .unwrap();
    let ticket = consent(&mut open, app("org.example.courriel"), mail);
    assert_eq!(
        open.release(ticket, mail, BOTH, T0).unwrap_err(),
        VaultError::Store(obsidienne_core::store::StoreError::NotFound)
    );
    let (_, counter, tickets) = open.lock().into_parts();
    store.write_new(&name(mail), &other).unwrap();
    let mut open = obsidienne_core::vault::Locked::new(store, counter, tickets)
        .open(commun::vsk(0), None)
        .unwrap();
    let ticket = consent(&mut open, app("org.example.courriel"), mail);
    assert_eq!(
        open.release(ticket, mail, BOTH, T0).unwrap_err(),
        VaultError::Format(FormatError::DigestMismatch)
    );
}

#[test]
fn consent_tickets_are_single_use_bound_and_short_lived() {
    let mut tickets = MemTickets::new();
    let who = app("org.example.courriel");
    let id = [3; 16];
    let ticket = tickets.issue_consent(who.clone(), id, T0);
    assert_eq!(format!("{ticket:?}"), "ConsentTicket(…)");
    let again = ConsentTicket::from_bytes(*ticket.bytes());
    assert_eq!(tickets.consent(&ticket, &id, T0), Ok(who.clone()));
    assert_eq!(tickets.consent(&again, &id, T0), Err(TicketError::Unknown));
    let ticket = tickets.issue_consent(who.clone(), id, T0);
    assert_eq!(
        tickets.consent(&ticket, &[4; 16], T0),
        Err(TicketError::WrongEntry)
    );
    let ticket = tickets.issue_consent(who.clone(), id, T0);
    assert_eq!(
        tickets.consent(&ticket, &id, Instant::from_millis(31_001)),
        Err(TicketError::Expired)
    );
    // Un consentement n'est pas une réauthentification.
    let ticket = tickets.issue_consent(who.clone(), id, T0);
    let disguised = obsidienne_core::ticket::ReauthTicket::from_bytes(*ticket.bytes());
    assert_eq!(
        tickets.reauth(&disguised, &Action::Reveal(id), T0),
        Err(TicketError::Unknown)
    );
    // À travers un emprunt.
    fn present<T: TicketVerifier>(
        mut t: T,
        ticket: &ConsentTicket,
    ) -> Result<Requester, TicketError> {
        t.consent(ticket, &[3; 16], T0)
    }
    let ticket = tickets.issue_consent(who.clone(), id, T0);
    assert_eq!(present(&mut tickets, &ticket), Ok(who));
}
