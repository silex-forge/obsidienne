//! Verrouillage, inactivité et réglages (plan O.2, tâches 8 et 10).

#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

mod commun;

use commun::{T0, TestRng, fresh, login, password, vsk};
use obsidienne_core::clock::Instant;
use obsidienne_core::session::Vault;
use obsidienne_core::ticket::{Action, ReauthTicket};
use obsidienne_core::vault::VaultError;
use obsidienne_format::{FormatError, Settings};

const fn at(ms: u64) -> Instant {
    Instant::from_millis(ms)
}

#[test]
fn lock_then_every_call_is_locked() {
    let mut open = fresh(1);
    let id = open
        .upsert(login("Courriel", b"mot de test"), 1, &mut TestRng(80))
        .unwrap();
    let mut vault = Vault::adopt(open, T0);
    assert!(vault.is_open());
    assert_eq!(format!("{vault:?}"), "Vault(ouvert)");
    assert_eq!(vault.open(T0).unwrap().len(), 1);

    vault.lock();
    assert!(!vault.is_open());
    assert_eq!(format!("{vault:?}"), "Vault(verrouillé)");
    assert_eq!(vault.open(T0).unwrap_err(), VaultError::Locked);
    assert_eq!(VaultError::Locked.to_string(), "coffre verrouillé");
    // Verrouiller deux fois ne casse rien.
    vault.lock();
    vault.tick(at(u64::MAX));
    assert_eq!(vault.open(T0).unwrap_err(), VaultError::Locked);

    // Mauvaise clé : refus, et le coffre reste verrouillé, intact.
    assert_eq!(
        vault.unlock(vsk(1), None, T0),
        Err(VaultError::Format(FormatError::Authentication))
    );
    assert!(!vault.is_open());
    assert_eq!(vault.unlock(vsk(0), None, T0), Ok(()));
    assert_eq!(password(vault.open(T0).unwrap(), id), b"mot de test");
    // Ouvrir un coffre ouvert est refusé, sans le fermer ni vérifier la clé.
    assert_eq!(vault.unlock(vsk(1), None, T0), Err(VaultError::AlreadyOpen));
    assert_eq!(
        VaultError::AlreadyOpen.to_string(),
        "le coffre est déjà ouvert"
    );
    assert!(vault.is_open());

    // Rendu verrouillé, depuis l'un ou l'autre état.
    let locked = vault.into_locked().unwrap();
    let vault = Vault::new(locked);
    assert!(!vault.is_open());
    assert!(vault.into_locked().unwrap().open(vsk(0), None).is_ok());
}

#[test]
fn inactivite_verrouille() {
    // Réglage par défaut : 5 min.
    let mut vault = Vault::adopt(fresh(1), T0);
    assert_eq!(vault.open(T0).unwrap().settings().inactivity_s, 300);
    // Une demande une milliseconde avant l'échéance est servie, et repousse
    // l'échéance.
    assert!(vault.open(at(300_999)).is_ok());
    assert!(vault.open(at(600_998)).is_ok());
    // À l'échéance exacte, le coffre est verrouillé, et le reste.
    assert_eq!(vault.open(at(900_998)).unwrap_err(), VaultError::Locked);
    assert!(!vault.is_open());
    assert_eq!(vault.open(at(900_998)).unwrap_err(), VaultError::Locked);
    assert_eq!(vault.open(T0).unwrap_err(), VaultError::Locked);

    // Rouvrir remet l'échéance à zéro ; la minuterie seule verrouille.
    vault.unlock(vsk(0), None, at(2_000_000)).unwrap();
    vault.tick(at(2_299_999));
    assert!(vault.is_open());
    vault.tick(at(2_300_000));
    assert!(!vault.is_open());

    // Une horloge qui recule ne verrouille pas.
    vault.unlock(vsk(0), None, at(3_000_000)).unwrap();
    assert!(vault.open(at(1_000)).is_ok());
    assert!(vault.open(at(300_999)).is_ok());

    // Le réglage du catalogue est respecté : 60 s.
    let now = at(300_999);
    let open = vault.open(now).unwrap();
    let minute = Settings {
        inactivity_s: 60,
        ..*open.settings()
    };
    let ticket = open.tickets_mut().issue(Action::Configure, now);
    open.configure(ticket, minute, now, &mut TestRng(81))
        .unwrap();
    assert!(vault.open(at(360_998)).is_ok());
    assert_eq!(vault.open(at(420_998)).unwrap_err(), VaultError::Locked);
    // Et il survit au verrouillage.
    vault.unlock(vsk(0), None, at(500_000)).unwrap();
    vault.tick(at(559_999));
    assert!(vault.is_open());
    vault.tick(at(560_000));
    assert!(!vault.is_open());
}

#[test]
fn politique_presse_papiers_coupe_par_defaut() {
    let mut open = fresh(1);
    let mut rng = TestRng(82);
    assert_eq!(*open.settings(), Settings::DEFAULT);
    assert!(!open.settings().clipboard);
    let allowed = Settings {
        clipboard: true,
        ..Settings::DEFAULT
    };
    let operations = open.store().operations();
    let generation = open.generation();

    // Sans ticket valide pour cela : refus, rien n'est écrit.
    let forged = ReauthTicket::from_bytes([0x5a; 32]);
    assert_eq!(
        open.configure(forged, allowed, T0, &mut rng),
        Err(VaultError::ReauthRequired)
    );
    let other = open.tickets_mut().issue(Action::Reveal([1; 16]), T0);
    assert_eq!(
        open.configure(other, allowed, T0, &mut rng),
        Err(VaultError::ReauthRequired)
    );
    let late = open.tickets_mut().issue(Action::Configure, T0);
    assert_eq!(
        open.configure(late, allowed, at(31_001), &mut rng),
        Err(VaultError::ReauthRequired)
    );
    // Un réglage hors bornes : refus du format, avant toute écriture.
    for inactivity_s in [0, 59, 86_401, u32::MAX] {
        let bad = Settings {
            inactivity_s,
            ..Settings::DEFAULT
        };
        let ticket = open.tickets_mut().issue(Action::Configure, T0);
        assert_eq!(
            open.configure(ticket, bad, T0, &mut rng),
            Err(VaultError::Format(FormatError::BadSettings)),
            "{inactivity_s}"
        );
    }
    assert_eq!(open.store().operations(), operations);
    assert!(!open.settings().clipboard);

    // Avec un ticket : le réglage change, seul, et survit à la réouverture.
    let ticket = open.tickets_mut().issue(Action::Configure, T0);
    open.configure(ticket, allowed, T0, &mut rng).unwrap();
    assert_eq!(*open.settings(), allowed);
    assert_eq!(open.generation(), generation + 1);
    let mut open = open.lock().open(vsk(0), None).unwrap();
    assert_eq!(*open.settings(), allowed);
    // Les bornes mêmes sont admises.
    for inactivity_s in [60, 86_400] {
        let edge = Settings {
            inactivity_s,
            clipboard: false,
        };
        let ticket = open.tickets_mut().issue(Action::Configure, T0);
        open.configure(ticket, edge, T0, &mut rng).unwrap();
        assert_eq!(*open.settings(), edge);
    }
}
