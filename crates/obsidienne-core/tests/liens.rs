//! Correspondance exacte (plan O.2, tâche 5 ; attaques V2 et V7).

#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

mod commun;

use commun::{TestRng, fresh, login};
use obsidienne_core::binding::{AppId, Requester, WebOrigin, is_local, matches};
use obsidienne_core::vault::VaultError;
use obsidienne_format::{FormatError, Link, Text};

fn app(id: &str) -> Requester {
    Requester::App(AppId::new(id).unwrap())
}

fn page(origin: &str) -> Requester {
    Requester::Browser {
        app: AppId::new("org.example.navigateur").unwrap(),
        origin: WebOrigin::new(origin).unwrap(),
    }
}

fn app_link(id: &str) -> Link {
    Link::App(Text::new(id).unwrap())
}

fn web_link(origin: &str) -> Link {
    Link::Web(Text::new(origin).unwrap())
}

#[test]
fn an_application_matches_its_exact_identity() {
    let links = [
        app_link("org.example.courriel"),
        app_link("org.example.agenda"),
    ];
    assert!(matches(&links, &app("org.example.courriel")));
    assert!(matches(&links, &app("org.example.agenda")));
    for other in [
        "org.example.courrie",
        "org.example.courriel2",
        "org.example.courriel.evil",
        "evil.org.example.courriel",
        "org.example",
        "org.exemple.courriel",
    ] {
        assert!(!matches(&links, &app(other)), "{other}");
    }
    assert!(!matches(&[], &app("org.example.courriel")));
}

#[test]
fn attaque_v7_origine_voisine() {
    let links = [
        web_link("https://exemple.org"),
        web_link("https://exemple.org:8443"),
    ];
    assert!(matches(&links, &page("https://exemple.org")));
    assert!(matches(&links, &page("https://exemple.org:8443")));
    for near in [
        "https://exemple.org.evil.test",
        "http://exemple.org",
        "https://exemple.org:8444",
        "https://exemple.org:844",
        "http://exemple.org:8443",
        "https://www.exemple.org",
        "https://sous.exemple.org",
        "https://exemple.or",
        "https://exemple.orgg",
        "https://xemple.org",
        "https://exemple-org.test",
        "https://xn--exmple-cua.org",
        "https://evil.test",
    ] {
        assert!(!matches(&links, &page(near)), "{near}");
    }
    // Le lien sur le port par défaut ne vaut pas pour un autre port.
    assert!(!matches(&links[..1], &page("https://exemple.org:8443")));
}

#[test]
fn an_origin_has_a_single_spelling() {
    for bad in [
        "https://exemple.org:443",
        "http://exemple.org:80",
        "https://Exemple.org",
        "https://exemple.org/",
        "https://exemple.org/chemin",
        // Identifiants devant l'hôte (écrit en deux morceaux : le contrôle des
        // documents prendrait la chaîne entière pour une adresse).
        concat!("https://exemple.org", "@", "evil.test"),
        "https://evil.test#exemple.org",
        "https://exemple.org.",
        "https://exemple.org:08443",
        "https://exemple.org:0",
        "https://exemple.org:65536",
        "ftp://exemple.org",
        "exemple.org",
        "https://",
        "https://exemplé.org",
    ] {
        assert_eq!(WebOrigin::new(bad), Err(FormatError::BadOrigin), "{bad}");
    }
    assert_eq!(
        WebOrigin::new("https://exemple.org:65535")
            .unwrap()
            .as_str(),
        "https://exemple.org:65535"
    );
    for bad in [
        "org",
        "Org.Example.App",
        "org..app",
        ".org.app",
        "org.app-",
        "a.b c",
    ] {
        assert_eq!(AppId::new(bad), Err(FormatError::BadLink), "{bad}");
    }
    assert_eq!(
        AppId::new("org.example.app").unwrap().as_str(),
        "org.example.app"
    );
}

#[test]
fn applications_and_pages_do_not_cross() {
    // Un navigateur, pour une page, ne reçoit pas ce qui est lié à une
    // application, fût-ce lui-même ; une application ne reçoit pas ce qui
    // est lié à une origine.
    let browser = [app_link("org.example.navigateur")];
    assert!(!matches(&browser, &page("https://exemple.org")));
    assert!(matches(&browser, &app("org.example.navigateur")));
    let site = [web_link("https://exemple.org")];
    assert!(!matches(&site, &app("org.example.navigateur")));
    // Un lien d'application dont le texte serait une origine ne vaut rien.
    let odd = [Link::App(Text::new("https://exemple.org").unwrap())];
    assert!(!matches(&odd, &page("https://exemple.org")));
}

#[test]
fn a_local_identity_is_not_a_link_target() {
    assert!(is_local(&app_link("local.3f2a9c")));
    assert!(!is_local(&app_link("org.local.app")));
    assert!(!is_local(&app_link("localhost.app")));
    assert!(!is_local(&web_link("https://local.test")));

    let mut open = fresh(1);
    let mut rng = TestRng(10);
    let mut draft = login("Outil", b"mot de test 1");
    draft.meta.links = vec![app_link("org.example.outil"), app_link("local.3f2a9c")];
    let operations = open.store().operations();
    assert_eq!(
        open.upsert(draft, 1, &mut rng),
        Err(VaultError::LocalTarget)
    );
    assert_eq!(open.store().operations(), operations);
    assert!(open.is_empty());
    assert_eq!(
        VaultError::LocalTarget.to_string(),
        "une identité locale ne peut pas être la cible d'un lien"
    );
}
