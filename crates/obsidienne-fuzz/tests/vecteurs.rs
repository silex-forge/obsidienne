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

/// Un coffre de `coffres.txt`, tel qu'il est committé.
struct Frozen {
    name: String,
    vsk: Key32,
    passphrase: Option<Vec<u8>>,
    vk: Vec<u8>,
    head: Vec<u8>,
    files: Vec<Vec<u8>>,
}

fn frozen() -> Vec<Frozen> {
    let text = std::fs::read_to_string(folder().join("coffres.txt")).unwrap();
    text.split("\n\n")
        .map(|block| {
            block
                .lines()
                .filter(|l| !l.starts_with('#'))
                .filter_map(|l| l.split_once(" = "))
                .collect::<Vec<_>>()
        })
        .filter(|b| !b.is_empty())
        .map(|b| {
            let one = |key: &str| {
                let mut found = b.iter().filter(|(k, _)| *k == key).map(|(_, v)| *v);
                let value = found.next().unwrap();
                assert!(found.next().is_none(), "{key} en double");
                value
            };
            Frozen {
                name: one("coffre").to_owned(),
                vsk: key(&hex(one("vsk"))),
                passphrase: (one("phrase") != "-").then(|| hex(one("phrase"))),
                vk: hex(one("vk")),
                head: hex(one("head")),
                files: b
                    .iter()
                    .filter(|(k, _)| *k == "entree")
                    .map(|(_, v)| hex(v))
                    .collect(),
            }
        })
        .collect()
}

/// Clairs d'un coffre, dans l'ordre de `coffres-lus.txt` : titre,
/// identifiant, liens, secrets de chaque entrée ; et ses clés d'entrée.
fn contents(
    head_bytes: &[u8],
    files: &[Vec<u8>],
    vsk: &Key32,
    passphrase: Option<&[u8]>,
) -> (Vec<Vec<u8>>, Vec<Vec<u8>>) {
    use obsidienne_format::{Budget, Link, entry, head};
    let opened = head::open(head_bytes, vsk, passphrase).unwrap();
    let uuid = opened.header.vault_uuid;
    assert_eq!(opened.catalogue.records.len(), files.len());
    let mut eks = Vec::new();
    let mut clear: Vec<Vec<u8>> = Vec::new();
    for (rec, file) in opened.catalogue.records.iter().zip(files) {
        let ek = entry::unwrap_entry_key(&opened.keys.wrap, &uuid, rec).unwrap();
        eks.push(ek.expose().to_vec());
        clear.push(rec.meta.title.as_bytes().to_vec());
        if let Some(u) = &rec.meta.username {
            clear.push(u.as_bytes().to_vec());
        }
        for link in &rec.meta.links {
            let (Link::App(t) | Link::Web(t)) = link;
            clear.push(t.as_bytes().to_vec());
        }
        let body =
            entry::open_entry(file, &uuid, rec, &opened.keys.wrap, &mut Budget::new()).unwrap();
        for secret in [&body.password, &body.notes].into_iter().flatten() {
            clear.push(secret.expose().to_vec());
        }
    }
    (clear, eks)
}

/// Les coffres de test committés restent lisibles : chacun s'ouvre avec sa
/// clé (et sa phrase), rend la clé de coffre écrite à côté de lui, et
/// contient exactement ce que le générateur de coffres de test y met. Leurs
/// octets ne se recalculent pas : identifiants, sels, clés et nonces sortent
/// du générateur d'Onyx, qui ne rejoue pas. Un coffre committé qui ne
/// s'ouvre plus est un changement du format v1, à décider et à noter.
#[test]
fn coffres_de_test_figes() {
    use obsidienne_format::head;
    let vaults = frozen();
    assert_eq!(
        vaults.iter().map(|v| v.name.as_str()).collect::<Vec<_>>(),
        fixtures::NAMES
    );
    for (v, name) in vaults.iter().zip(fixtures::NAMES) {
        assert_eq!(
            v.passphrase.as_deref(),
            (name != "ordinaire").then_some(fixtures::PASSPHRASE),
            "{name}"
        );
        let opened = head::open(&v.head, &v.vsk, v.passphrase.as_deref()).unwrap();
        assert_eq!(opened.vk.expose().as_slice(), v.vk.as_slice(), "{name}");
        assert_eq!(v.files.len(), 3, "{name}");
        // Même contenu qu'un coffre de test neuf du même nom.
        let fresh = fixtures::build(name).unwrap();
        let (committed, _) = contents(&v.head, &v.files, &v.vsk, v.passphrase.as_deref());
        let (rebuilt, _) = contents(&fresh.head, &fresh.files, &fresh.vsk, fresh.passphrase);
        assert_eq!(committed, rebuilt, "{name}");
        // Sans la phrase, un coffre renforcé reste fermé.
        if v.passphrase.is_some() {
            assert!(head::open(&v.head, &v.vsk, None).is_err(), "{name}");
        }
    }
    // Le fichier a la forme que le générateur écrit.
    let shape = |text: &str| -> Vec<String> {
        text.lines()
            .map(|l| l.split(" = ").next().unwrap_or_default().to_owned())
            .collect()
    };
    let committed = std::fs::read_to_string(folder().join("coffres.txt")).unwrap();
    assert_eq!(shape(&fixtures::render().unwrap()), shape(&committed));
}

/// Ce qu'un lecteur indépendant (écrit d'après la spécification seule, hors
/// du dépôt) a dérivé des coffres de test committés : Obsidienne retrouve
/// chaque clé intermédiaire et chaque clair, dans le même ordre.
#[test]
fn coffres_lus_par_un_lecteur_independant() {
    use obsidienne_format::head;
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
    for v in frozen() {
        let name = &v.name;
        let read = blocks.next().unwrap();
        let get = |key: &str| -> Vec<Vec<u8>> {
            read.iter()
                .filter(|(k, _)| k == key)
                .map(|(_, v)| hex(v))
                .collect()
        };
        assert_eq!(read[0], ("coffre".to_owned(), name.clone()));
        let header = head::read_header(&v.head).unwrap();
        let r = header
            .reinforced
            .as_ref()
            .map(|r| argon::argon2id(&r.params, fixtures::PASSPHRASE, &r.salt).unwrap());
        let vwk =
            obsidienne_format::keys::vwk(&v.vsk, &header.vault_uuid, header.flags(), r.as_ref())
                .unwrap();
        let opened = head::open(&v.head, &v.vsk, v.passphrase.as_deref()).unwrap();
        assert_eq!(get("vwk"), vec![vwk.expose().to_vec()], "{name}");
        assert_eq!(get("vk"), vec![opened.vk.expose().to_vec()], "{name}");
        assert_eq!(get("k_cat"), vec![opened.keys.catalogue.expose().to_vec()]);
        assert_eq!(get("k_wrap"), vec![opened.keys.wrap.expose().to_vec()]);
        let (clear, eks) = contents(&v.head, &v.files, &v.vsk, v.passphrase.as_deref());
        assert_eq!(get("ek"), eks, "{name}");
        assert_eq!(get("clair"), clear, "{name}");
    }
    assert!(blocks.next().is_none());
}
