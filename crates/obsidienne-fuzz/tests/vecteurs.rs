//! Vecteurs figés (plan O.1, tâche 14) : `tests/vecteurs/` est recalculé par
//! des implémentations indépendantes (`independant.py` : OpenSSL par
//! `cryptography`, référence C d'Argon2) ; ici, Obsidienne doit retrouver les
//! mêmes octets. Vecteurs de test seulement.

#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::collections::HashMap;
use std::path::PathBuf;

use obsidienne_format::crypto::{Domain, KdfParams, Key32, argon, hkdf_sha512};
use obsidienne_format::keys;
use obsidienne_fuzz::fixtures;

fn folder() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/vecteurs")
}

fn blocks(name: &str) -> Vec<HashMap<String, String>> {
    let text = std::fs::read_to_string(folder().join(name)).unwrap();
    text.split("\n\n")
        .map(|block| {
            block
                .lines()
                .filter(|l| !l.starts_with('#'))
                .filter_map(|l| l.split_once(" = "))
                .map(|(k, v)| (k.to_owned(), v.to_owned()))
                .collect::<HashMap<_, _>>()
        })
        .filter(|b| !b.is_empty())
        .collect()
}

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

/// Morceaux séparés par des virgules, « - » pour aucun.
fn parts(s: &str) -> Vec<Vec<u8>> {
    if s == "-" {
        Vec::new()
    } else {
        s.split(',').map(hex).collect()
    }
}

fn key(bytes: &[u8]) -> Key32 {
    Key32::from_bytes(bytes.try_into().unwrap())
}

/// Chaque dérivation de la hiérarchie, par l'encadrement d'Onyx
/// (`hkdf_sha512`) puis par la fonction d'Obsidienne qui la porte.
#[test]
fn hkdf_comme_openssl() {
    let cases = blocks("hkdf.txt");
    assert_eq!(cases.len(), 8);
    for b in cases {
        let salt = if b["sel"] == "-" {
            Vec::new()
        } else {
            hex(&b["sel"])
        };
        let ikm = parts(&b["ikm"]);
        let ikm_refs: Vec<&[u8]> = ikm.iter().map(Vec::as_slice).collect();
        let context = parts(&b["contexte"]);
        let context_refs: Vec<&[u8]> = context.iter().map(Vec::as_slice).collect();
        let label: &'static [u8] = Vec::leak(hex(&b["domaine"]));
        let expected = hex(&b["okm"]);
        let okm = hkdf_sha512(
            &Domain::try_new(label).unwrap(),
            &salt,
            &ikm_refs,
            &context_refs,
        )
        .unwrap();
        assert_eq!(okm.expose().as_slice(), expected.as_slice(), "{}", b["nom"]);
        let uuid: Option<[u8; 16]> = salt.clone().try_into().ok();
        let ours = match (b["nom"].as_str(), uuid) {
            ("vwk ordinaire", Some(u)) => keys::vwk(&key(&ikm[0]), &u, 0, None),
            ("vwk renforce", Some(u)) => keys::vwk(&key(&ikm[0]), &u, 1, Some(&key(&ikm[1]))),
            ("vwk recuperation", Some(u)) => keys::vwk(&key(&ikm[0]), &u, 3, Some(&key(&ikm[1]))),
            ("rwk", Some(u)) => keys::rwk(&key(&ikm[0]), &u, &key(&ikm[1])),
            ("k_cat", Some(u)) => keys::derive(&key(&ikm[0]), &u).map(|k| k.catalogue),
            ("k_wrap", Some(u)) => keys::derive(&key(&ikm[0]), &u).map(|k| k.wrap),
            ("k_exp", Some(u)) => keys::export_key(&key(&ikm[0]), &u),
            ("sel vide", None) => continue,
            (other, _) => panic!("cas inconnu : {other}"),
        };
        assert_eq!(
            ours.unwrap().expose().as_slice(),
            expected.as_slice(),
            "{}",
            b["nom"]
        );
    }
}

#[test]
fn argon2id_comme_la_reference_c() {
    let cases = blocks("argon2id.txt");
    assert_eq!(cases.len(), 4);
    for b in cases {
        let params = KdfParams::new(
            b["m"].parse().unwrap(),
            b["t"].parse().unwrap(),
            b["p"].parse().unwrap(),
        )
        .unwrap();
        let salt: [u8; 16] = hex(&b["sel"]).try_into().unwrap();
        let out = argon::argon2id(&params, &hex(&b["phrase"]), &salt).unwrap();
        assert_eq!(
            out.expose().as_slice(),
            hex(&b["sortie"]).as_slice(),
            "{}",
            b["nom"]
        );
    }
}

/// Le format est figé : les coffres de test se réécrivent octet pour octet.
/// Une différence est un changement du format v1, à décider et à noter.
#[test]
fn coffres_de_test_figes() {
    let committed = std::fs::read_to_string(folder().join("coffres.txt")).unwrap();
    assert!(
        fixtures::render().unwrap() == committed,
        "coffres.txt diffère : le format v1 a changé"
    );
}

/// Ce qu'un lecteur indépendant (écrit d'après la spécification seule, hors
/// du dépôt) a dérivé des coffres de test : Obsidienne retrouve chaque clé
/// intermédiaire et chaque clair, dans le même ordre.
#[test]
fn coffres_lus_par_un_lecteur_independant() {
    use obsidienne_format::{Budget, Link, entry, head};
    let text = std::fs::read_to_string(folder().join("coffres-lus.txt")).unwrap();
    let mut blocks = text
        .split("\n\n")
        .map(|b| {
            b.lines()
                .filter(|l| !l.starts_with('#'))
                .filter_map(|l| l.split_once(" = "))
                .map(|(k, v)| (k.to_owned(), v.to_owned()))
                .collect::<Vec<_>>()
        })
        .filter(|b| !b.is_empty());
    for name in fixtures::NAMES {
        let read = blocks.next().unwrap();
        let get = |key: &str| -> Vec<Vec<u8>> {
            read.iter()
                .filter(|(k, _)| k == key)
                .map(|(_, v)| hex(v))
                .collect()
        };
        assert_eq!(read[0], ("coffre".to_owned(), name.to_owned()));
        let v = fixtures::build(name).unwrap();
        let header = head::read_header(&v.head).unwrap();
        let r = header
            .reinforced
            .as_ref()
            .map(|r| argon::argon2id(&r.params, fixtures::PASSPHRASE, &r.salt).unwrap());
        let vwk =
            obsidienne_format::keys::vwk(&v.vsk, &header.vault_uuid, header.flags(), r.as_ref())
                .unwrap();
        let opened = head::open(&v.head, &v.vsk, v.passphrase).unwrap();
        assert_eq!(get("vwk"), vec![vwk.expose().to_vec()], "{name}");
        assert_eq!(get("vk"), vec![opened.vk.expose().to_vec()], "{name}");
        assert_eq!(get("k_cat"), vec![opened.keys.catalogue.expose().to_vec()]);
        assert_eq!(get("k_wrap"), vec![opened.keys.wrap.expose().to_vec()]);
        let mut eks = Vec::new();
        let mut clear: Vec<Vec<u8>> = Vec::new();
        for (rec, file) in opened.catalogue.records.iter().zip(&v.files) {
            let ek = entry::unwrap_entry_key(&opened.keys.wrap, &header.vault_uuid, rec).unwrap();
            eks.push(ek.expose().to_vec());
            clear.push(rec.meta.title.as_bytes().to_vec());
            if let Some(u) = &rec.meta.username {
                clear.push(u.as_bytes().to_vec());
            }
            for link in &rec.meta.links {
                let (Link::App(t) | Link::Web(t)) = link;
                clear.push(t.as_bytes().to_vec());
            }
            let body = entry::open_entry(
                file,
                &header.vault_uuid,
                rec,
                &opened.keys.wrap,
                &mut Budget::new(),
            )
            .unwrap();
            for secret in [&body.password, &body.notes].into_iter().flatten() {
                clear.push(secret.expose().to_vec());
            }
        }
        assert_eq!(get("ek"), eks, "{name}");
        assert_eq!(get("clair"), clear, "{name}");
    }
    assert!(blocks.next().is_none());
}
