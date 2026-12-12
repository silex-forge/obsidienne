//! Générateurs de valeurs valides du format : textes, liens, catalogues,
//! corps d'entrée, coffres. Chaque valeur produite respecte les règles ; les
//! cibles la mutent ensuite.

use obsidienne_format::crypto::{
    CryptoError, EntropySource, Key32, RandomError, RandomSource, SecretBytes, aead, once,
};
use obsidienne_format::{
    Catalogue, EntryBody, EntryId, Field, Kind, Link, Meta, Record, Settings, Text, Totp,
    TotpAlgorithm,
};

use crate::rng::Rng;

/// Le générateur sert aussi de source d'entropie au format (jamais pour un
/// vrai coffre) : chaque tirage passe par un générateur d'Onyx neuf.
impl EntropySource for Rng {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), RandomError> {
        Rng::fill(self, out);
        Ok(())
    }
}

impl RandomSource for Rng {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), CryptoError> {
        once::fill(self, out)
    }

    fn nonce(&mut self) -> Result<aead::Nonce, CryptoError> {
        once::nonce(self)
    }

    fn key(&mut self) -> Result<Key32, CryptoError> {
        once::key(self)
    }
}

/// Morceaux de texte : ASCII, accents, idéogrammes, emoji, et les bornes
/// des plages refusées (pour que les mutations y tombent près).
const PIECES: &[&str] = &[
    "a", "Z", "0", " ", "-", ".", "é", "È", "ß", "ŉ", "語", "🔑", "\u{00a0}", "\u{feff}",
    "\u{2065}", "\u{206a}", "\u{200d}", "courrier", "banque",
];

/// Texte valide d'au plus `max` octets (au moins un caractère).
pub fn text(rng: &mut Rng, max: usize) -> Text {
    let mut s = String::new();
    let parts = rng.index(6).saturating_add(1);
    for _ in 0..parts {
        let piece = rng.pick(PIECES, "a");
        if s.len().saturating_add(piece.len()) <= max {
            s.push_str(piece);
        }
    }
    if s.is_empty() {
        s.push('a');
    }
    Text::new(&s).unwrap_or_else(|_| fallback())
}

fn fallback() -> Text {
    // `Text::new` ne refuse rien aujourd'hui ; un refus futur deviendrait
    // ici un texte fixe plutôt qu'une panique.
    match Text::new("a") {
        Ok(t) => t,
        Err(_) => unreachable_text(),
    }
}

#[allow(clippy::panic)]
fn unreachable_text() -> Text {
    // Une panique est un échec de la campagne, rejouable par sa graine.
    panic!("Text::new refuse « a »")
}

fn label(rng: &mut Rng) -> String {
    let alphabet = b"abcdefghijklmnopqrstuvwxyz0123456789";
    let len = rng.index(10).saturating_add(1);
    let mut out: String = (0..len)
        .map(|_| char::from(rng.pick(alphabet, b'a')))
        .collect();
    if len > 2 && rng.one_in(3) {
        out.replace_range(1..2, "-");
    }
    out
}

/// Identifiant d'application valide.
pub fn app_id(rng: &mut Rng) -> String {
    let parts = rng.index(3).saturating_add(2);
    let id: Vec<String> = (0..parts).map(|_| label(rng)).collect();
    let mut id = id.join(".");
    id.truncate(64);
    while id.ends_with(['.', '-']) {
        id.pop();
    }
    id
}

/// Origine web valide.
pub fn origin(rng: &mut Rng) -> String {
    let scheme = rng.pick(&["https", "http"], "https");
    let parts = rng.index(3).saturating_add(1);
    let host: Vec<String> = (0..parts).map(|_| label(rng)).collect();
    let mut out = format!("{scheme}://{}", host.join("."));
    if rng.one_in(3) {
        let port = rng.below(65_535).saturating_add(1);
        let default = if scheme == "https" { 443 } else { 80 };
        if port != default {
            out.push_str(&format!(":{port}"));
        }
    }
    out
}

fn as_text(s: &str) -> Text {
    Text::new(s).unwrap_or_else(|_| fallback())
}

/// Métadonnées valides.
pub fn meta(rng: &mut Rng) -> Meta {
    let mut links: Vec<Link> = (0..rng.index(4))
        .map(|_| {
            if rng.one_in(2) {
                Link::App(as_text(&app_id(rng)))
            } else {
                Link::Web(as_text(&origin(rng)))
            }
        })
        .collect();
    links.sort();
    links.dedup();
    let mut tags: Vec<Text> = (0..rng.index(4)).map(|_| text(rng, 64)).collect();
    tags.sort_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
    tags.dedup_by(|a, b| a.as_bytes() == b.as_bytes());
    Meta {
        title: text(rng, 256),
        username: if rng.one_in(2) {
            Some(text(rng, 256))
        } else {
            None
        },
        links,
        tags,
    }
}

fn entry_id(rng: &mut Rng) -> EntryId {
    let mut id = [0u8; 16];
    rng.fill(&mut id);
    if let Some(b) = id.first_mut() {
        *b |= 1;
    }
    id
}

/// Enregistrement valide (empreinte et enveloppe quelconques).
pub fn record(rng: &mut Rng) -> Record {
    let mut digest = [0u8; 32];
    let mut ek_nonce = [0u8; 24];
    let mut ek_sealed = [0u8; 48];
    rng.fill(&mut digest);
    rng.fill(&mut ek_nonce);
    rng.fill(&mut ek_sealed);
    let created = rng.below(1 << 40);
    Record {
        id: entry_id(rng),
        version: rng.below(1000).saturating_add(1),
        digest,
        ek_nonce,
        ek_sealed,
        kind: if rng.one_in(4) {
            Kind::Note
        } else {
            Kind::Login
        },
        created,
        modified: created.saturating_add(rng.below(1 << 20)),
        meta: meta(rng),
    }
}

/// Catalogue valide de 0 à `max` enregistrements.
pub fn catalogue(rng: &mut Rng, max: usize) -> Catalogue {
    let mut records: Vec<Record> = (0..rng.index(max.saturating_add(1)))
        .map(|_| record(rng))
        .collect();
    records.sort_by_key(|r| r.id);
    records.dedup_by_key(|r| r.id);
    Catalogue {
        settings: Settings {
            inactivity_s: u32::try_from(rng.below(86_341))
                .unwrap_or(0)
                .saturating_add(60),
            clipboard: rng.one_in(2),
        },
        records,
    }
}

fn secret(rng: &mut Rng, max: usize) -> SecretBytes {
    SecretBytes::copy_of(text(rng, max).as_bytes())
}

/// Corps valide, cohérent avec `kind`.
pub fn body(rng: &mut Rng, kind: Kind) -> EntryBody {
    let note = kind == Kind::Note;
    let mut fields: Vec<Field> = (0..rng.index(4))
        .map(|_| Field {
            name: text(rng, 64),
            hidden: rng.one_in(2),
            value: if rng.one_in(4) {
                SecretBytes::copy_of(b"")
            } else {
                secret(rng, 1024)
            },
        })
        .collect();
    fields.sort_by(|a, b| a.name.as_bytes().cmp(b.name.as_bytes()));
    fields.dedup_by(|a, b| a.name.as_bytes() == b.name.as_bytes());
    let totp = (!note && rng.one_in(3)).then(|| {
        let len = rng.index(64).saturating_add(1);
        Totp {
            algorithm: rng.pick(
                &[
                    TotpAlgorithm::Sha1,
                    TotpAlgorithm::Sha256,
                    TotpAlgorithm::Sha512,
                ],
                TotpAlgorithm::Sha1,
            ),
            digits: rng.pick(&[6, 7, 8], 6),
            period: u16::try_from(rng.below(286))
                .unwrap_or(0)
                .saturating_add(15),
            secret: SecretBytes::new(rng.bytes(len)),
        }
    });
    EntryBody {
        password: (!note && !rng.one_in(4)).then(|| secret(rng, 1024)),
        notes: (note || rng.one_in(2)).then(|| secret(rng, 32 * 1024)),
        totp,
        fields,
    }
}

/// Clé de session de test, tirée du générateur.
pub fn key(rng: &mut Rng) -> Key32 {
    let mut k = [0u8; 32];
    rng.fill(&mut k);
    Key32::from_bytes(k)
}
