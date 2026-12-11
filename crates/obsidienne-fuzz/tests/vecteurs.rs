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

use obsidienne_crypto::{KdfParams, argon, hkdf_sha512};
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

#[test]
fn hkdf_comme_openssl() {
    let cases = blocks("hkdf.txt");
    assert_eq!(cases.len(), 8);
    for b in cases {
        let okm = hkdf_sha512(&hex(&b["sel"]), &[&hex(&b["ikm"])], &[&hex(&b["info"])]).unwrap();
        assert_eq!(
            okm.expose().as_slice(),
            hex(&b["okm"]).as_slice(),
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
