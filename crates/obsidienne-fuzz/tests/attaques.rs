//! Attaques du modèle de menace (conception §1, V12 à V18), une par test,
//! sur les trois coffres de test. Tout est **vecteur de test**.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use obsidienne_format::{Budget, FormatError, check_rollback, entry, head};
use obsidienne_fuzz::fixtures::{self, PLAINTEXTS, TestVault};
use obsidienne_fuzz::rng::Rng;

fn ordinary() -> TestVault {
    fixtures::build("ordinaire").unwrap()
}

fn open(v: &TestVault, head_bytes: &[u8]) -> Result<head::OpenedHead, FormatError> {
    head::open(head_bytes, &v.vsk, v.passphrase)
}

/// Réécrit le coffre à la génération suivante (même contenu).
fn next_generation(v: &TestVault, from: &[u8], seed: u64) -> Vec<u8> {
    let opened = open(v, from).unwrap();
    let mut h = opened.header.clone();
    h.generation += 1;
    head::seal(
        &h,
        &opened.wraps,
        &opened.keys.catalogue,
        &opened.catalogue,
        &mut Rng::new(seed),
    )
    .unwrap()
}

#[test]
fn attaque_v12_retour_arriere() {
    let v = ordinary();
    let g1 = v.head.clone();
    let g2 = next_generation(&v, &g1, 1);
    let stored = check_rollback(None, &g1).unwrap();
    let stored = check_rollback(Some(&stored), &g2).unwrap();
    // Le fichier ancien, parfaitement authentique, est refusé.
    assert!(open(&v, &g1).is_ok());
    assert_eq!(
        check_rollback(Some(&stored), &g1).err(),
        Some(FormatError::Rollback)
    );
}

#[test]
fn attaque_v12_fourche() {
    let v = ordinary();
    let a = next_generation(&v, &v.head, 1);
    let b = next_generation(&v, &v.head, 2);
    let stored = check_rollback(Some(&check_rollback(None, &v.head).unwrap()), &a).unwrap();
    assert_eq!(
        check_rollback(Some(&stored), &b).err(),
        Some(FormatError::Forked)
    );
}

#[test]
fn attaque_v12_entree_ancienne() {
    // L'entrée 1 passe en version 2 ; on remet le fichier de version 1.
    let v = ordinary();
    let opened = open(&v, &v.head).unwrap();
    let uuid = opened.header.vault_uuid;
    let mut record = opened.catalogue.records[0].clone();
    let mut rng = Rng::new(5);
    let ek = obsidienne_format::crypto::RandomSource::key(&mut rng).unwrap();
    let body = obsidienne_format::EntryBody {
        password: Some(obsidienne_format::crypto::SecretBytes::copy_of(
            b"nouveau mot de passe de test",
        )),
        ..Default::default()
    };
    let v2 = entry::seal_entry(&uuid, &record.id, 2, &ek, &body, &mut rng).unwrap();
    let (n, s) =
        entry::wrap_entry_key(&opened.keys.wrap, &uuid, &record.id, 2, &ek, &mut rng).unwrap();
    record.version = 2;
    record.digest = obsidienne_format::crypto::digest::sha256(&v2);
    record.ek_nonce = n;
    record.ek_sealed = s;
    let mut budget = Budget::new();
    assert!(entry::open_entry(&v2, &uuid, &record, &opened.keys.wrap, &mut budget).is_ok());
    assert_eq!(
        entry::open_entry(&v.files[0], &uuid, &record, &opened.keys.wrap, &mut budget).err(),
        Some(FormatError::DigestMismatch)
    );
    // Même si l'empreinte suivait (catalogue lui-même altéré), la version
    // écrite dans le fichier trahit l'ancienne entrée.
    let mut forged = record.clone();
    forged.digest = obsidienne_format::crypto::digest::sha256(&v.files[0]);
    assert_eq!(
        entry::open_entry(&v.files[0], &uuid, &forged, &opened.keys.wrap, &mut budget).err(),
        Some(FormatError::WrongEntry)
    );
}

#[test]
fn attaque_v13_octet_change() {
    let v = ordinary();
    for at in 0..v.head.len() {
        let mut bad = v.head.clone();
        bad[at] ^= 0x01;
        assert!(open(&v, &bad).is_err(), "head, octet {at} changé, accepté");
    }
    let opened = open(&v, &v.head).unwrap();
    for (file, record) in v.files.iter().zip(&opened.catalogue.records) {
        for at in 0..file.len() {
            let mut bad = file.clone();
            bad[at] ^= 0x80;
            let r = entry::open_entry(
                &bad,
                &opened.header.vault_uuid,
                record,
                &opened.keys.wrap,
                &mut Budget::new(),
            );
            assert!(r.is_err(), "entrée, octet {at} changé, acceptée");
        }
    }
}

#[test]
fn attaque_v13_octet_change_renforce() {
    // L'en-tête en clair d'un coffre renforcé : chaque octet changé est
    // refusé (avant Argon2id quand le champ est hors bornes, par l'AEAD
    // sinon). Les octets suivants sont couverts sur le coffre ordinaire.
    let v = fixtures::build("recuperation").unwrap();
    for at in 0..head::PLAIN_LEN {
        let mut bad = v.head.clone();
        bad[at] ^= 0x01;
        assert!(open(&v, &bad).is_err(), "octet {at} changé, accepté");
        let rk = v.recovery_key.as_ref().unwrap();
        assert!(
            head::open_recovery(&bad, &v.vsk, rk).is_err(),
            "récupération, octet {at}"
        );
    }
}

#[test]
fn attaque_v15_tronque_a_chaque_octet() {
    let v = ordinary();
    for len in 0..v.head.len() {
        assert!(open(&v, &v.head[..len]).is_err(), "tronqué à {len}");
    }
    let opened = open(&v, &v.head).unwrap();
    let record = &opened.catalogue.records[0];
    for len in 0..v.files[0].len() {
        let r = entry::open_entry(
            &v.files[0][..len],
            &opened.header.vault_uuid,
            record,
            &opened.keys.wrap,
            &mut Budget::new(),
        );
        assert!(r.is_err());
    }
}

#[test]
fn attaque_v15_longueurs_extremes() {
    let v = ordinary();
    for len in [0u32, 1, 15, 16, 255, 271, 272, 273, u32::MAX, 1 << 31] {
        let mut bad = v.head.clone();
        bad[248..252].copy_from_slice(&len.to_le_bytes());
        assert!(
            matches!(
                head::read_header(&bad).err(),
                Some(FormatError::BadLength | FormatError::Truncated | FormatError::TrailingBytes)
            ),
            "longueur {len}"
        );
    }
}

#[test]
fn attaque_v15_sections_en_double_et_texte_invalide() {
    let mut body = Vec::new();
    for _ in 0..2 {
        body.extend_from_slice(&1u16.to_le_bytes());
        body.extend_from_slice(&3u32.to_le_bytes());
        body.extend_from_slice(b"abc");
    }
    assert_eq!(
        entry::decode_body(&body, &mut Budget::new()).err(),
        Some(FormatError::Order)
    );
    let mut bad = 2u16.to_le_bytes().to_vec();
    bad.extend_from_slice(&2u32.to_le_bytes());
    bad.extend_from_slice(b"\xc0\xaf");
    assert_eq!(
        entry::decode_body(&bad, &mut Budget::new()).err(),
        Some(FormatError::BadText)
    );
}

#[test]
fn attaque_v16_entree_echangee_cle_deplacee_autre_coffre() {
    let v = ordinary();
    let opened = open(&v, &v.head).unwrap();
    let uuid = opened.header.vault_uuid;
    let (a, b) = (&opened.catalogue.records[0], &opened.catalogue.records[1]);
    let wrap = &opened.keys.wrap;
    let mut budget = Budget::new();
    // Fichier de A sous l'enregistrement de B.
    assert_eq!(
        entry::open_entry(&v.files[0], &uuid, b, wrap, &mut budget).err(),
        Some(FormatError::DigestMismatch)
    );
    // … même avec l'empreinte recopiée (catalogue altéré) : identifiant faux.
    let mut b2 = b.clone();
    b2.digest = a.digest;
    assert_eq!(
        entry::open_entry(&v.files[0], &uuid, &b2, wrap, &mut budget).err(),
        Some(FormatError::WrongEntry)
    );
    // Clé de A déplacée dans B.
    let mut b3 = b.clone();
    b3.ek_nonce = a.ek_nonce;
    b3.ek_sealed = a.ek_sealed;
    assert_eq!(
        entry::open_entry(&v.files[1], &uuid, &b3, wrap, &mut budget).err(),
        Some(FormatError::Authentication)
    );
    // Entrée d'un autre coffre.
    let other = fixtures::build("renforce").unwrap();
    assert_eq!(
        entry::open_entry(&other.files[0], &uuid, a, wrap, &mut budget).err(),
        Some(FormatError::DigestMismatch)
    );
    let mut a2 = a.clone();
    a2.digest = obsidienne_format::crypto::digest::sha256(&other.files[0]);
    assert_eq!(
        entry::open_entry(&other.files[0], &uuid, &a2, wrap, &mut budget).err(),
        Some(FormatError::WrongVault)
    );
}

#[test]
fn attaque_v17_corps_substitue() {
    // Le chiffré du corps de B greffé sous l'en-tête de A.
    let v = ordinary();
    let opened = open(&v, &v.head).unwrap();
    let uuid = opened.header.vault_uuid;
    let a = &opened.catalogue.records[0];
    let mut grafted = v.files[0][..entry::HEADER_LEN].to_vec();
    grafted[80..84].copy_from_slice(&v.files[1][80..84]);
    grafted.extend_from_slice(&v.files[1][entry::HEADER_LEN..]);
    let mut budget = Budget::new();
    assert_eq!(
        entry::open_entry(&grafted, &uuid, a, &opened.keys.wrap, &mut budget).err(),
        Some(FormatError::DigestMismatch)
    );
    let mut forged = a.clone();
    forged.digest = obsidienne_format::crypto::digest::sha256(&grafted);
    assert_eq!(
        entry::open_entry(&grafted, &uuid, &forged, &opened.keys.wrap, &mut budget).err(),
        Some(FormatError::Authentication)
    );
}

#[test]
fn attaque_v18_parametres_argon2() {
    let v = fixtures::build("renforce").unwrap();
    for (m, t, p) in [
        (u32::MAX, 3, 1),
        (1_048_577, 3, 1),
        (65_536, u32::MAX, 1),
        (65_536, 65, 1),
        (65_536, 3, 17u32),
        (65_535, 3, 1),
    ] {
        let mut bad = v.head.clone();
        bad[40..44].copy_from_slice(&m.to_le_bytes());
        bad[44..48].copy_from_slice(&t.to_le_bytes());
        bad[48..52].copy_from_slice(&p.to_le_bytes());
        let start = std::time::Instant::now();
        assert_eq!(open(&v, &bad).err(), Some(FormatError::KdfParams));
        // Refus avant tout calcul : bien moins qu'un Argon2id de 64 Mio.
        assert!(start.elapsed().as_millis() < 50, "({m}, {t}, {p})");
    }
}

#[test]
fn vecteurs_aucun_clair() {
    for name in fixtures::NAMES {
        let v = fixtures::build(name).unwrap();
        let mut written = vec![&v.head];
        written.extend(v.files.iter());
        for bytes in written {
            for clear in PLAINTEXTS {
                assert!(
                    !bytes.windows(clear.len()).any(|w| w == clear.as_bytes()),
                    "{name} : « {clear} » en clair"
                );
            }
            for key in [v.vsk.expose(), v.vk.expose()] {
                assert!(
                    !bytes.windows(32).any(|w| w == key),
                    "{name} : clé en clair"
                );
            }
        }
        // Et les trois coffres s'ouvrent.
        assert!(open(&v, &v.head).is_ok(), "{name}");
        if let Some(rk) = &v.recovery_key {
            assert!(head::open_recovery(&v.head, &v.vsk, rk).is_ok());
        }
    }
}
