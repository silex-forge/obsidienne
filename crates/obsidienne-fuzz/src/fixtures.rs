//! Les trois coffres de test, déterministes : ordinaire, renforcé, renforcé
//! avec clé de récupération. Tout ce qu'ils contiennent — clés, phrase, mots
//! de passe, titres — est un **vecteur de test**, jamais un secret.

use obsidienne_format::crypto::{KdfParams, Key32, RandomSource, SecretBytes};
use obsidienne_format::{
    Catalogue, EntryBody, FormatError, Kind, Link, Meta, Record, Settings, Text, entry, head,
};

use crate::rng::Rng;

/// Phrase des coffres renforcés de test.
pub const PASSPHRASE: &[u8] = b"vecteur de test : phrase du coffre renforce";

/// Chaînes en clair des coffres de test : aucune ne doit paraître dans les
/// octets écrits.
pub const PLAINTEXTS: &[&str] = &[
    "Courrier de test",
    "Banque de test",
    "Note de test",
    "alice.test",
    "org.exemple.courrier",
    "https://banque.exemple.org",
    "mot de passe de demonstration 1",
    "mot de passe de demonstration 2",
    "contenu de la note de demonstration",
];

/// Un coffre de test écrit.
#[derive(Debug)]
pub struct TestVault {
    /// Nom (`ordinaire`, `renforce`, `recuperation`).
    pub name: &'static str,
    /// Clé de session de test.
    pub vsk: Key32,
    /// Phrase, pour un coffre renforcé.
    pub passphrase: Option<&'static [u8]>,
    /// Clé de récupération, s'il y en a une.
    pub recovery_key: Option<Key32>,
    /// Clé du coffre.
    pub vk: Key32,
    /// Octets de `head`.
    pub head: Vec<u8>,
    /// Fichiers d'entrée, dans l'ordre du catalogue.
    pub files: Vec<Vec<u8>>,
}

fn text(s: &str) -> Result<Text, FormatError> {
    Text::new(s)
}

/// Paramètres d'Argon2id des coffres de test : les plus petits permis.
///
/// # Errors
/// Jamais en pratique (bornes du format).
pub fn test_params() -> Result<KdfParams, FormatError> {
    Ok(KdfParams::new(65_536, 3, 1)?)
}

/// Une entrée des coffres de test.
struct Spec {
    rank: u8,
    kind: Kind,
    title: &'static str,
    user: Option<&'static str>,
    links: Vec<Link>,
    body: EntryBody,
}

fn entries(
    rng: &mut Rng,
    uuid: &[u8; 16],
    wrap: &Key32,
) -> Result<(Vec<Record>, Vec<Vec<u8>>), FormatError> {
    let specs = [
        Spec {
            rank: 1,
            kind: Kind::Login,
            title: "Courrier de test",
            user: Some("alice.test"),
            links: vec![Link::App(text("org.exemple.courrier")?)],
            body: EntryBody {
                password: Some(SecretBytes::copy_of(b"mot de passe de demonstration 1")),
                ..EntryBody::default()
            },
        },
        Spec {
            rank: 2,
            kind: Kind::Login,
            title: "Banque de test",
            user: None,
            links: vec![Link::Web(text("https://banque.exemple.org")?)],
            body: EntryBody {
                password: Some(SecretBytes::copy_of(b"mot de passe de demonstration 2")),
                ..EntryBody::default()
            },
        },
        Spec {
            rank: 3,
            kind: Kind::Note,
            title: "Note de test",
            user: None,
            links: vec![],
            body: EntryBody {
                notes: Some(SecretBytes::copy_of(b"contenu de la note de demonstration")),
                ..EntryBody::default()
            },
        },
    ];
    let mut records = Vec::new();
    let mut files = Vec::new();
    for Spec {
        rank: n,
        kind,
        title,
        user,
        links,
        body,
    } in specs
    {
        let mut id = [0u8; 16];
        rng.fill(&mut id);
        // Identifiants croissants : premier octet = rang.
        if let Some(b) = id.first_mut() {
            *b = n;
        }
        let ek = RandomSource::key(rng)?;
        let file = entry::seal_entry(uuid, &id, 1, &ek, &body, rng)?;
        let (ek_nonce, ek_sealed) = entry::wrap_entry_key(wrap, uuid, &id, 1, &ek, rng)?;
        records.push(Record {
            id,
            version: 1,
            digest: obsidienne_format::crypto::digest::sha256(&file),
            ek_nonce,
            ek_sealed,
            kind,
            created: 1_765_400_000,
            modified: 1_765_400_000,
            meta: Meta {
                title: text(title)?,
                username: user.map(text).transpose()?,
                links,
                tags: vec![],
            },
        });
        files.push(file);
    }
    Ok((records, files))
}

/// Écrit le coffre de test `name` (`ordinaire`, `renforce`, `recuperation`).
///
/// # Errors
/// Seulement si le format refusait ses propres valeurs (un défaut).
pub fn build(name: &'static str) -> Result<TestVault, FormatError> {
    let seed = match name {
        "ordinaire" => 1,
        "renforce" => 2,
        _ => 3,
    };
    let mut rng = Rng::new(0x6f62_7369_0000_0000 | seed);
    let vsk = RandomSource::key(&mut rng)?;
    let reinforce = match name {
        "ordinaire" => None,
        _ => Some(head::Reinforce {
            params: test_params()?,
            passphrase: PASSPHRASE,
            recovery: name == "recuperation",
        }),
    };
    let created = head::create(&vsk, reinforce.as_ref(), &mut rng)?;
    let uuid = created.header.vault_uuid;
    let keys = obsidienne_format::keys::derive(&created.vk, &uuid)?;
    let (records, files) = entries(&mut rng, &uuid, &keys.wrap)?;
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
    )?;
    Ok(TestVault {
        name,
        vsk,
        passphrase: reinforce.as_ref().map(|_| PASSPHRASE),
        recovery_key: created.recovery_key,
        vk: created.vk,
        head,
        files,
    })
}

/// Noms des trois coffres de test.
pub const NAMES: [&str; 3] = ["ordinaire", "renforce", "recuperation"];

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Les trois coffres de test au format de `tests/vecteurs/coffres.txt`,
/// relu par `tests/vecteurs/independant.py`.
///
/// # Errors
/// Seulement si le format refusait ses propres valeurs (un défaut).
pub fn render() -> Result<String, FormatError> {
    let mut out = String::from(
        "# Coffres de test d'Obsidienne (format v1). VECTEURS DE TEST : aucune clé ni\n\
         # phrase réelle. Produit par `cargo run -p obsidienne-fuzz --bin\n\
         # obsidienne-vecteurs`, relu par independant.py.\n",
    );
    for name in NAMES {
        let v = build(name)?;
        out.push_str(&format!(
            "\ncoffre = {name}\nvsk = {}\n",
            hex(v.vsk.expose())
        ));
        out.push_str(&format!(
            "phrase = {}\n",
            v.passphrase.map_or_else(|| "-".into(), hex)
        ));
        out.push_str(&format!(
            "rk = {}\n",
            v.recovery_key
                .as_ref()
                .map_or_else(|| "-".into(), |k| hex(k.expose()))
        ));
        out.push_str(&format!(
            "vk = {}\nhead = {}\n",
            hex(v.vk.expose()),
            hex(&v.head)
        ));
        for file in &v.files {
            out.push_str(&format!("entree = {}\n", hex(file)));
        }
    }
    Ok(out)
}
