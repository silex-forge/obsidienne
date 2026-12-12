//! Règles du format v1 (docs/design/format.md), une par test ou par table.
//! Toutes les clés et phrases sont des **vecteurs de test**, pas des secrets.

// Tests : les paniques sont les échecs, l'arithmétique et l'indexation
// portent sur des données construites ici.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation
)]

use obsidienne_format::crypto::{
    CryptoError, EntropySource, KdfParams, Key32, RandomError, RandomSource, SecretBytes, aead,
    once,
};
use obsidienne_format::{
    Budget, Catalogue, EntryBody, Field, FormatError, Kind, Link, Meta, Record, RollbackRecord,
    Settings, Text, Totp, TotpAlgorithm, catalogue, check_rollback, entry, head, pad, text,
};

/// Source déterministe : compteur passé dans SplitMix64 (pas cryptographique).
struct TestRng(u64);

impl RandomSource for TestRng {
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

impl EntropySource for TestRng {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), RandomError> {
        for b in out {
            self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            *b = (z ^ (z >> 31)) as u8;
        }
        Ok(())
    }
}

fn vsk() -> Key32 {
    let mut k = [0u8; 32];
    for (i, b) in k.iter_mut().enumerate() {
        *b = i as u8;
    }
    Key32::from_bytes(k)
}

/// Paramètres minimaux permis (64 Mio) : assez pour tester sans attendre.
fn small() -> KdfParams {
    KdfParams::new(65_536, 3, 1).unwrap()
}

const PHRASE: &[u8] = b"vecteur de test, pas un secret";

fn text(s: &str) -> Text {
    Text::new(s).unwrap()
}

fn record(id: u8, rng: &mut TestRng, wrap: &Key32, uuid: &[u8; 16]) -> (Record, Vec<u8>) {
    let mut entry_id = [0u8; 16];
    entry_id[15] = id;
    let ek = RandomSource::key(rng).unwrap();
    let body = EntryBody {
        password: Some(SecretBytes::copy_of(b"mot de passe de demonstration")),
        ..EntryBody::default()
    };
    let file = entry::seal_entry(uuid, &entry_id, 1, &ek, &body, rng).unwrap();
    let (ek_nonce, ek_sealed) = entry::wrap_entry_key(wrap, uuid, &entry_id, 1, &ek, rng).unwrap();
    let rec = Record {
        id: entry_id,
        version: 1,
        digest: obsidienne_format::crypto::digest::sha256(&file),
        ek_nonce,
        ek_sealed,
        kind: Kind::Login,
        created: 1_700_000_000,
        modified: 1_700_000_100,
        meta: Meta {
            title: text("Courrier de démonstration"),
            username: Some(text("alice")),
            links: vec![
                Link::App(text("org.exemple.courrier")),
                Link::Web(text("https://courrier.exemple.org")),
            ],
            tags: vec![text("perso"), text("travail")],
        },
    };
    (rec, file)
}

// ---------------------------------------------------------------- textes

#[test]
fn texts_accepted_and_refused() {
    assert!(text::check_text("Élan vital ✓".as_bytes(), 64, false).is_ok());
    assert!(text::check_text(b"ligne\nligne", 64, true).is_ok());
    for (bytes, err) in [
        (&b""[..], FormatError::BadText),
        (b"a\nb", FormatError::BadText),
        (b"\x00", FormatError::BadText),
        (b"\x7f", FormatError::BadText),
        ("\u{0085}".as_bytes(), FormatError::BadText),
        ("a\u{202e}b".as_bytes(), FormatError::BadText),
        ("a\u{2066}b".as_bytes(), FormatError::BadText),
        ("\u{200f}".as_bytes(), FormatError::BadText),
        (b"\xc0\xaf", FormatError::BadText),     // surlong
        (b"\xed\xa0\x80", FormatError::BadText), // substitut
        (b"\xff", FormatError::BadText),
    ] {
        assert_eq!(
            text::check_text(bytes, 64, false).err(),
            Some(err),
            "{bytes:?}"
        );
    }
    assert!(text::check_text(&[b'a'; 64], 64, false).is_ok());
    assert_eq!(
        text::check_text(&[b'a'; 65], 64, false).err(),
        Some(FormatError::TooLong)
    );
}

#[test]
fn app_ids_follow_geode() {
    for ok in ["org.exemple", "a.b", "org.exemple.courrier-2", "x1.y2.z3"] {
        assert!(text::check_app_id(ok.as_bytes()).is_ok(), "{ok}");
    }
    let long = format!("a.{}", "b".repeat(62));
    assert!(text::check_app_id(long.as_bytes()).is_ok());
    let too_long = format!("a.{}", "b".repeat(63));
    for bad in [
        "ab",
        "abc",
        ".a.b",
        "a.b.",
        "-a.b",
        "a.b-",
        "a..b",
        "A.b",
        "a_b.c",
        "a.b c",
        too_long.as_str(),
    ] {
        assert_eq!(
            text::check_app_id(bad.as_bytes()).err(),
            Some(FormatError::BadLink),
            "{bad}"
        );
    }
}

#[test]
fn origins_are_canonical() {
    for ok in [
        "https://exemple.org",
        "http://exemple.org",
        "https://a.b.c.exemple.org:8443",
        "https://xn--exmple-cva.org",
        "http://localhost:8080",
        "https://exemple.org:1",
        "https://exemple.org:65535",
        "http://exemple.org:443",
    ] {
        assert!(text::check_origin(ok.as_bytes()).is_ok(), "{ok}");
    }
    let label63 = format!("https://{}.org", "a".repeat(63));
    assert!(text::check_origin(label63.as_bytes()).is_ok());
    let label64 = format!("https://{}.org", "a".repeat(64));
    for bad in [
        "https://exemple.org:443",
        "http://exemple.org:80",
        "https://Exemple.org",
        "https://exemple.org/",
        "https://exemple.org/chemin",
        "ftp://exemple.org",
        "https://",
        "https://exemple..org",
        "https://exemple.org.",
        "https://-exemple.org",
        "https://exemple-.org",
        "https://exemple.org:0",
        "https://exemple.org:080",
        "https://exemple.org:65536",
        "https://exemple.org:",
        "https://exe_mple.org",
        "https://user\x40exemple.org", // « @ » échappé : pas d’adresse dans le dépôt
        "https://exemple.org?q",
        "https://éxemple.org",
        "exemple.org",
        label64.as_str(),
    ] {
        assert_eq!(
            text::check_origin(bad.as_bytes()).err(),
            Some(FormatError::BadOrigin),
            "{bad}"
        );
    }
}

// ---------------------------------------------------------------- remplissage

#[test]
fn padding_is_canonical() {
    for n in [0usize, 1, 251, 252, 253, 508, 1000] {
        let body = vec![7u8; n];
        let padded = pad::pad(&body, 4096).unwrap();
        let expected = ((4 + n).div_ceil(256) * 256).max(256);
        assert_eq!(padded.len(), expected, "n = {n}");
        assert_eq!(pad::unpad(padded.expose()).unwrap(), body.as_slice());
    }
    let mut padded = pad::pad(b"abc", 4096).unwrap().expose().to_vec();
    padded[200] = 1;
    assert_eq!(pad::unpad(&padded).err(), Some(FormatError::BadPadding));
    // Un granule de trop.
    let mut long = pad::pad(b"abc", 4096).unwrap().expose().to_vec();
    long.extend_from_slice(&[0; 256]);
    assert_eq!(pad::unpad(&long).err(), Some(FormatError::BadPadding));
    // Longueur annoncée au-delà du reste.
    let mut lie = vec![0u8; 256];
    lie[..4].copy_from_slice(&253u32.to_le_bytes());
    assert_eq!(pad::unpad(&lie).err(), Some(FormatError::BadPadding));
    lie[..4].copy_from_slice(&u32::MAX.to_le_bytes());
    assert_eq!(pad::unpad(&lie).err(), Some(FormatError::BadPadding));
    assert_eq!(pad::unpad(&[0; 3]).err(), Some(FormatError::BadPadding));
    assert_eq!(pad::pad(&[0; 4093], 4096).err(), Some(FormatError::TooLong));
    assert!(pad::pad(&[0; 4092], 4096).is_ok());
}

// ---------------------------------------------------------------- catalogue

fn sample_catalogue(rng: &mut TestRng, wrap: &Key32, uuid: &[u8; 16]) -> (Catalogue, Vec<Vec<u8>>) {
    let (a, fa) = record(1, rng, wrap, uuid);
    let (b, fb) = record(2, rng, wrap, uuid);
    (
        Catalogue {
            settings: Settings::DEFAULT,
            records: vec![a, b],
        },
        vec![fa, fb],
    )
}

#[test]
fn catalogue_round_trip_is_exact() {
    let mut rng = TestRng(1);
    let wrap = Key32::from_bytes([9; 32]);
    let (cat, _) = sample_catalogue(&mut rng, &wrap, &[5; 16]);
    let bytes = catalogue::encode(&cat).unwrap();
    let back = catalogue::decode(bytes.expose(), &mut Budget::new()).unwrap();
    assert_eq!(catalogue::encode(&back).unwrap().expose(), bytes.expose());
    assert_eq!(back.records.len(), 2);
    assert_eq!(
        back.records[0].meta.title.as_str(),
        "Courrier de démonstration"
    );
}

/// Ce que la lecture refuserait ne s'écrit pas : un réglage d'inactivité
/// hors bornes rendrait le coffre illisible.
#[test]
fn settings_out_of_bounds_are_not_written() {
    let mut rng = TestRng(3);
    let (mut cat, _) = sample_catalogue(&mut rng, &Key32::from_bytes([9; 32]), &[5; 16]);
    for inactivity_s in [0, 59, 86_401, u32::MAX] {
        cat.settings.inactivity_s = inactivity_s;
        assert_eq!(
            catalogue::encode(&cat).err(),
            Some(FormatError::BadSettings),
            "{inactivity_s}"
        );
    }
    for inactivity_s in [60, 86_400] {
        cat.settings.inactivity_s = inactivity_s;
        let bytes = catalogue::encode(&cat).unwrap();
        let back = catalogue::decode(bytes.expose(), &mut Budget::new()).unwrap();
        assert_eq!(back.settings.inactivity_s, inactivity_s);
    }
}

#[test]
fn catalogue_rules() {
    let mut rng = TestRng(2);
    let wrap = Key32::from_bytes([9; 32]);
    let uuid = [5; 16];

    let (mut cat, _) = sample_catalogue(&mut rng, &wrap, &uuid);
    cat.records.swap(0, 1);
    assert_eq!(catalogue::encode(&cat).err(), Some(FormatError::Order));

    let (mut cat, _) = sample_catalogue(&mut rng, &wrap, &uuid);
    cat.records[1].id = cat.records[0].id;
    assert_eq!(catalogue::encode(&cat).err(), Some(FormatError::Order));

    let (mut cat, _) = sample_catalogue(&mut rng, &wrap, &uuid);
    cat.records[0].id = [0; 16];
    assert_eq!(catalogue::encode(&cat).err(), Some(FormatError::Reserved));

    let (mut cat, _) = sample_catalogue(&mut rng, &wrap, &uuid);
    cat.records[0].version = 0;
    assert_eq!(catalogue::encode(&cat).err(), Some(FormatError::BadVersion));

    let (mut cat, _) = sample_catalogue(&mut rng, &wrap, &uuid);
    cat.records[0].modified = cat.records[0].created - 1;
    assert_eq!(catalogue::encode(&cat).err(), Some(FormatError::BadTime));

    let (mut cat, _) = sample_catalogue(&mut rng, &wrap, &uuid);
    cat.records[0].meta.links.swap(0, 1);
    assert_eq!(catalogue::encode(&cat).err(), Some(FormatError::Order));

    let (mut cat, _) = sample_catalogue(&mut rng, &wrap, &uuid);
    cat.records[0].meta.tags = vec![text("b"), text("a")];
    assert_eq!(catalogue::encode(&cat).err(), Some(FormatError::Order));

    let (mut cat, _) = sample_catalogue(&mut rng, &wrap, &uuid);
    cat.records[0].meta.links = vec![Link::Web(text("https://exemple.org:443"))];
    assert_eq!(catalogue::encode(&cat).err(), Some(FormatError::BadOrigin));

    let (mut cat, _) = sample_catalogue(&mut rng, &wrap, &uuid);
    cat.settings.inactivity_s = 59;
    assert_eq!(
        catalogue::encode(&cat).err(),
        Some(FormatError::BadSettings)
    );
    cat.settings.inactivity_s = 86_401;
    assert_eq!(
        catalogue::encode(&cat).err(),
        Some(FormatError::BadSettings)
    );
    cat.settings.inactivity_s = 86_400;
    assert!(catalogue::encode(&cat).is_ok());

    let (mut cat, _) = sample_catalogue(&mut rng, &wrap, &uuid);
    cat.records[0].meta.links = (0..33)
        .map(|i| Link::Web(text(&format!("https://h{i:02}.org"))))
        .collect();
    assert_eq!(catalogue::encode(&cat).err(), Some(FormatError::TooMany));
    cat.records[0].meta.links.pop();
    assert!(catalogue::encode(&cat).is_ok());
}

#[test]
fn catalogue_decode_refusals() {
    let mut rng = TestRng(3);
    let wrap = Key32::from_bytes([9; 32]);
    let (cat, _) = sample_catalogue(&mut rng, &wrap, &[5; 16]);
    let good = catalogue::encode(&cat).unwrap().expose().to_vec();
    // Tronqué à chaque octet : jamais accepté, jamais de panique.
    for len in 0..good.len() {
        assert!(
            catalogue::decode(&good[..len], &mut Budget::new()).is_err(),
            "{len}"
        );
    }
    let mut trailing = good.clone();
    trailing.push(0);
    assert_eq!(
        catalogue::decode(&trailing, &mut Budget::new()).err(),
        Some(FormatError::TrailingBytes)
    );
    // Drapeau de réglage inconnu.
    let mut flags = good.clone();
    flags[4] = 2;
    assert_eq!(
        catalogue::decode(&flags, &mut Budget::new()).err(),
        Some(FormatError::UnknownFlags)
    );
    // Nombre d'entrées au-delà du plafond : refusé avant allocation.
    let mut many = good[..8].to_vec();
    many.extend_from_slice(&4097u32.to_le_bytes());
    assert_eq!(
        catalogue::decode(&many, &mut Budget::new()).err(),
        Some(FormatError::TooMany)
    );
    // Budget épuisé.
    assert_eq!(
        catalogue::decode(&good, &mut Budget::with(3)).err(),
        Some(FormatError::Budget)
    );
}

#[test]
fn reserved_kinds_are_refused() {
    let mut rng = TestRng(4);
    let wrap = Key32::from_bytes([9; 32]);
    let (cat, _) = sample_catalogue(&mut rng, &wrap, &[5; 16]);
    let good = catalogue::encode(&cat).unwrap().expose().to_vec();
    // Premier enregistrement à l'octet 12 ; kind à 12 + 128.
    let at = 12 + 16 + 8 + 32 + 24 + 48;
    for (kind, err) in [
        (0u8, FormatError::UnknownKind),
        (3, FormatError::Reserved),
        (4, FormatError::Reserved),
        (5, FormatError::UnknownKind),
    ] {
        let mut bad = good.clone();
        bad[at] = kind;
        assert_eq!(
            catalogue::decode(&bad, &mut Budget::new()).err(),
            Some(err),
            "{kind}"
        );
    }
    let mut bad = good.clone();
    bad[at + 1] = 1;
    assert_eq!(
        catalogue::decode(&bad, &mut Budget::new()).err(),
        Some(FormatError::UnknownFlags)
    );
    let mut bad = good;
    bad[at + 2] = 1;
    assert_eq!(
        catalogue::decode(&bad, &mut Budget::new()).err(),
        Some(FormatError::Reserved)
    );
}

// ---------------------------------------------------------------- corps

fn full_body() -> EntryBody {
    EntryBody {
        password: Some(SecretBytes::copy_of(b"correct cheval pile agrafe")),
        notes: Some(SecretBytes::copy_of("note\nsur deux lignes".as_bytes())),
        totp: Some(Totp {
            algorithm: TotpAlgorithm::Sha256,
            digits: 6,
            period: 30,
            secret: SecretBytes::copy_of(b"12345678901234567890"),
        }),
        fields: vec![
            Field {
                name: text("code"),
                hidden: true,
                value: SecretBytes::copy_of(b"0000"),
            },
            Field {
                name: text("question"),
                hidden: false,
                value: SecretBytes::copy_of(b""),
            },
        ],
    }
}

#[test]
fn body_round_trip_and_rules() {
    let bytes = entry::encode_body(&full_body()).unwrap();
    let back = entry::decode_body(bytes.expose(), &mut Budget::new()).unwrap();
    assert_eq!(entry::encode_body(&back).unwrap().expose(), bytes.expose());

    let mut b = full_body();
    b.totp.as_mut().unwrap().digits = 9;
    assert_eq!(entry::encode_body(&b).err(), Some(FormatError::BadTotp));
    let mut b = full_body();
    b.totp.as_mut().unwrap().period = 14;
    assert_eq!(entry::encode_body(&b).err(), Some(FormatError::BadTotp));
    let mut b = full_body();
    b.totp.as_mut().unwrap().secret = SecretBytes::copy_of(&[1; 65]);
    assert_eq!(entry::encode_body(&b).err(), Some(FormatError::BadTotp));
    let mut b = full_body();
    b.fields.swap(0, 1);
    assert_eq!(entry::encode_body(&b).err(), Some(FormatError::Order));
    let mut b = full_body();
    b.password = Some(SecretBytes::copy_of(&[b'a'; 1025]));
    assert_eq!(entry::encode_body(&b).err(), Some(FormatError::TooLong));
    let mut b = full_body();
    b.password = Some(SecretBytes::copy_of(b""));
    assert_eq!(entry::encode_body(&b).err(), Some(FormatError::Empty));
    let mut b = full_body();
    b.password = Some(SecretBytes::copy_of(b"\xff"));
    assert_eq!(entry::encode_body(&b).err(), Some(FormatError::BadText));

    // Sections réservées : clé SSH (5) et clé d'accès (6).
    for tag in [5u16, 6] {
        let mut raw = tag.to_le_bytes().to_vec();
        raw.extend_from_slice(&1u32.to_le_bytes());
        raw.push(0);
        assert_eq!(
            entry::decode_body(&raw, &mut Budget::new()).err(),
            Some(FormatError::Reserved)
        );
    }
    let mut raw = 7u16.to_le_bytes().to_vec();
    raw.extend_from_slice(&1u32.to_le_bytes());
    raw.push(0);
    assert_eq!(
        entry::decode_body(&raw, &mut Budget::new()).err(),
        Some(FormatError::UnknownSection)
    );
}

#[test]
fn note_kind_consistency() {
    let note = EntryBody {
        notes: Some(SecretBytes::copy_of(b"seulement une note")),
        ..EntryBody::default()
    };
    assert!(entry::check_kind(Kind::Note, &note).is_ok());
    assert_eq!(
        entry::check_kind(Kind::Note, &full_body()).err(),
        Some(FormatError::KindMismatch)
    );
    assert_eq!(
        entry::check_kind(Kind::Note, &EntryBody::default()).err(),
        Some(FormatError::KindMismatch)
    );
    assert!(entry::check_kind(Kind::Login, &full_body()).is_ok());
}

// ---------------------------------------------------------------- en-tête

fn ordinary(rng: &mut TestRng) -> (head::Created, Vec<u8>, Vec<Vec<u8>>) {
    let created = head::create(&vsk(), None, rng).unwrap();
    let keys = obsidienne_format::keys::derive(&created.vk, &created.header.vault_uuid).unwrap();
    let (cat, files) = sample_catalogue(rng, &keys.wrap, &created.header.vault_uuid);
    let bytes = head::seal(&created.header, &created.wraps, &keys.catalogue, &cat, rng).unwrap();
    (created, bytes, files)
}

#[test]
fn ordinary_head_round_trip() {
    let mut rng = TestRng(10);
    let (created, bytes, files) = ordinary(&mut rng);
    assert!(created.recovery_key.is_none());
    let opened = head::open(&bytes, &vsk(), None).unwrap();
    assert_eq!(opened.vk.expose(), created.vk.expose());
    assert_eq!(opened.header.generation, 1);
    assert_eq!(opened.catalogue.records.len(), 2);
    // Réécriture à la génération 2 : enveloppes de VK recopiées, rien d'autre à fournir.
    let mut next = opened.header.clone();
    next.generation = 2;
    let again = head::seal(
        &next,
        &opened.wraps,
        &opened.keys.catalogue,
        &opened.catalogue,
        &mut rng,
    )
    .unwrap();
    assert_eq!(again[80..224], bytes[80..224]);
    assert_eq!(
        head::open(&again, &vsk(), None).unwrap().header.generation,
        2
    );
    // Une entrée s'ouvre sous l'enregistrement qui la cite.
    let rec = &opened.catalogue.records[0];
    let body = entry::open_entry(
        &files[0],
        &opened.header.vault_uuid,
        rec,
        &opened.keys.wrap,
        &mut Budget::new(),
    )
    .unwrap();
    assert_eq!(
        body.password.unwrap().expose(),
        b"mot de passe de demonstration"
    );
}

#[test]
fn wrong_keys_are_refused() {
    let mut rng = TestRng(11);
    let (_, bytes, _) = ordinary(&mut rng);
    let other = Key32::from_bytes([0xee; 32]);
    assert_eq!(
        head::open(&bytes, &other, None).err(),
        Some(FormatError::Authentication)
    );
    assert_eq!(
        head::open(&bytes, &vsk(), Some(PHRASE)).err(),
        Some(FormatError::Passphrase)
    );
    assert_eq!(
        head::open_recovery(&bytes, &vsk(), &other).err(),
        Some(FormatError::NoRecovery)
    );
}

#[test]
#[cfg_attr(miri, ignore = "Argon2id de 64 Mio : trop lent sous Miri")]
fn reinforced_head_and_recovery() {
    let mut rng = TestRng(12);
    let reinforce = head::Reinforce {
        params: small(),
        passphrase: PHRASE,
        recovery: true,
    };
    let created = head::create(&vsk(), Some(&reinforce), &mut rng).unwrap();
    let keys = obsidienne_format::keys::derive(&created.vk, &created.header.vault_uuid).unwrap();
    let cat = Catalogue {
        settings: Settings::DEFAULT,
        records: vec![],
    };
    let bytes = head::seal(
        &created.header,
        &created.wraps,
        &keys.catalogue,
        &cat,
        &mut rng,
    )
    .unwrap();
    let rk = created.recovery_key.as_ref().unwrap();

    assert_eq!(
        head::open(&bytes, &vsk(), None).err(),
        Some(FormatError::Passphrase)
    );
    assert_eq!(
        head::open(&bytes, &vsk(), Some(b"mauvaise phrase de test")).err(),
        Some(FormatError::Authentication)
    );
    let by_phrase = head::open(&bytes, &vsk(), Some(PHRASE)).unwrap();
    let by_recovery = head::open_recovery(&bytes, &vsk(), rk).unwrap();
    assert_eq!(by_phrase.vk.expose(), created.vk.expose());
    assert_eq!(by_recovery.vk.expose(), created.vk.expose());
    // Mauvaise clé de récupération, ou bonne clé sans la session.
    assert_eq!(
        head::open_recovery(&bytes, &vsk(), &Key32::from_bytes([1; 32])).err(),
        Some(FormatError::Authentication)
    );
    assert_eq!(
        head::open_recovery(&bytes, &Key32::from_bytes([2; 32]), rk).err(),
        Some(FormatError::Authentication)
    );
    // La clé de récupération n'est pas la sortie d'Argon2id de la phrase.
    let r = obsidienne_format::crypto::argon::argon2id(
        &small(),
        PHRASE,
        &created.header.reinforced.as_ref().unwrap().salt,
    )
    .unwrap();
    assert_ne!(r.expose(), rk.expose());
}

#[test]
fn header_field_refusals() {
    let mut rng = TestRng(13);
    let (_, good, _) = ordinary(&mut rng);
    let case = |at: usize, value: u8| {
        let mut bad = good.clone();
        bad[at] = value;
        head::read_header(&bad).err()
    };
    assert_eq!(case(0, b'X'), Some(FormatError::BadMagic));
    assert_eq!(case(8, 2), Some(FormatError::UnsupportedVersion));
    assert_eq!(case(10, 4), Some(FormatError::UnknownFlags));
    assert_eq!(case(10, 2), Some(FormatError::FlagConflict));
    assert_eq!(case(12, 1), Some(FormatError::Reserved));
    assert_eq!(case(52, 1), Some(FormatError::Reserved));
    assert_eq!(case(40, 1), Some(FormatError::KdfParams));
    assert_eq!(case(64, 1), Some(FormatError::KdfParams));
    assert_eq!(case(152, 1), Some(FormatError::Reserved));
    assert_eq!(case(200, 1), Some(FormatError::Reserved));
    let mut zero_uuid = good.clone();
    zero_uuid[16..32].fill(0);
    assert_eq!(
        head::read_header(&zero_uuid).err(),
        Some(FormatError::Reserved)
    );
    let mut zero_gen = good.clone();
    zero_gen[32..40].fill(0);
    assert_eq!(
        head::read_header(&zero_gen).err(),
        Some(FormatError::BadGeneration)
    );
    let mut len = good.clone();
    len[248..252].copy_from_slice(&(256u32 + 16 + 1).to_le_bytes());
    assert_eq!(head::read_header(&len).err(), Some(FormatError::BadLength));
    len[248..252].copy_from_slice(&u32::MAX.to_le_bytes());
    assert_eq!(head::read_header(&len).err(), Some(FormatError::BadLength));
    let mut trailing = good.clone();
    trailing.push(0);
    assert_eq!(
        head::read_header(&trailing).err(),
        Some(FormatError::TrailingBytes)
    );
    for cut in [0, 7, 79, 251, 252, good.len() - 1] {
        assert!(head::read_header(&good[..cut]).is_err(), "{cut}");
    }
}

#[test]
fn reinforced_params_out_of_bounds_never_run_argon2() {
    let mut rng = TestRng(14);
    let (_, good, _) = ordinary(&mut rng);
    // Drapeau REINFORCED avec m = 4 Gio annoncé : refusé en lisant l'en-tête.
    let mut bad = good;
    bad[10] = 1;
    bad[40..44].copy_from_slice(&u32::MAX.to_le_bytes());
    bad[44..48].copy_from_slice(&3u32.to_le_bytes());
    bad[48..52].copy_from_slice(&1u32.to_le_bytes());
    bad[64] = 1;
    let start = std::time::Instant::now();
    assert_eq!(
        head::open(&bad, &vsk(), Some(PHRASE)).err(),
        Some(FormatError::KdfParams)
    );
    assert!(start.elapsed().as_millis() < 500);
}
/// Bornes d'Argon2id (format §2.3, `KdfParams::new` d'Onyx) :
/// Politique d'Argon2id d'Obsidienne (format §2.3, Onyx `KdfPolicy`) :
/// au-delà de 256 Mio, de quatre passes ou de quatre voies, un en-tête est
/// refusé en le lisant, avant tout calcul (relecture d'Onyx I-5 : 1 Gio et
/// 64 passes passaient) ; la création refuse de même, pour que tout coffre
/// écrit soit lisible.
#[test]
fn kdf_policy_bounds_reading_and_creation() {
    let mut rng = TestRng(15);
    let (_, good, _) = ordinary(&mut rng);
    let header = |m: u32, t: u32, p: u32| {
        let mut bad = good.clone();
        bad[10] = 1;
        bad[40..44].copy_from_slice(&m.to_le_bytes());
        bad[44..48].copy_from_slice(&t.to_le_bytes());
        bad[48..52].copy_from_slice(&p.to_le_bytes());
        bad[64] = 1;
        head::read_header(&bad).err()
    };
    for (m, t, p) in [
        (1_048_576, 64, 1),
        (262_145, 3, 1),
        (65_536, 5, 1),
        (65_536, 3, 5),
        (65_535, 3, 1),
        (65_536, 2, 1),
        (65_536, 3, 0),
    ] {
        assert_eq!(header(m, t, p), Some(FormatError::KdfParams), "{m} {t} {p}");
    }
    assert_eq!(header(262_144, 4, 4), None);
    let start = std::time::Instant::now();
    let mut hostile = good.clone();
    hostile[10] = 1;
    hostile[40..44].copy_from_slice(&1_048_576u32.to_le_bytes());
    hostile[44..48].copy_from_slice(&64u32.to_le_bytes());
    hostile[48..52].copy_from_slice(&1u32.to_le_bytes());
    hostile[64] = 1;
    assert_eq!(
        head::open(&hostile, &vsk(), Some(PHRASE)).err(),
        Some(FormatError::KdfParams)
    );
    assert!(start.elapsed().as_millis() < 500);
    // En écriture, des paramètres hors bornes ne se construisent même pas :
    // un coffre écrit peut toujours être relu.
    for (m, t, p) in [
        (524_288, 3, 1),
        (262_145, 3, 1),
        (65_535, 3, 1),
        (65_536, 2, 1),
        (65_536, 5, 1),
        (65_536, 3, 0),
        (65_536, 3, 5),
    ] {
        assert_eq!(
            KdfParams::new(m, t, p).err(),
            Some(CryptoError::KdfParams),
            "{m} {t} {p}"
        );
    }
    // Le défaut provisoire d'un coffre renforcé est dans les bornes.
    let (m, t, p) = obsidienne_format::limits::KDF_DEFAULT;
    assert_eq!((m, t, p), (131_072, 3, 4));
    assert!(KdfParams::new(m, t, p).is_ok());
}

// ---------------------------------------------------------------- entrées

#[test]
fn entry_binding() {
    let mut rng = TestRng(20);
    let (created, bytes, files) = ordinary(&mut rng);
    let opened = head::open(&bytes, &vsk(), None).unwrap();
    let uuid = opened.header.vault_uuid;
    let [a, b] = [&opened.catalogue.records[0], &opened.catalogue.records[1]];
    let wrap = &opened.keys.wrap;
    let mut budget = Budget::new();
    // Fichier de A sous l'enregistrement de B : l'empreinte l'arrête d'abord.
    assert_eq!(
        entry::open_entry(&files[0], &uuid, b, wrap, &mut budget).err(),
        Some(FormatError::DigestMismatch)
    );
    // Enveloppe de la clé de A recopiée dans B (empreinte juste) : AEAD refuse.
    let mut b2 = b.clone();
    b2.ek_nonce = a.ek_nonce;
    b2.ek_sealed = a.ek_sealed;
    assert_eq!(
        entry::open_entry(&files[1], &uuid, &b2, wrap, &mut budget).err(),
        Some(FormatError::Authentication)
    );
    // Autre coffre.
    assert_eq!(
        entry::open_entry(&files[0], &[7; 16], a, wrap, &mut budget).err(),
        Some(FormatError::WrongVault)
    );
    // Enregistrement qui cite une autre version.
    let mut a2 = a.clone();
    a2.version = 2;
    assert_eq!(
        entry::open_entry(&files[0], &uuid, &a2, wrap, &mut budget).err(),
        Some(FormatError::WrongEntry)
    );
    drop(created);
}

// ---------------------------------------------------------------- anti-retour

#[test]
fn rollback_table() {
    let mut rng = TestRng(30);
    let (created, g1, _) = ordinary(&mut rng);
    let keys = obsidienne_format::keys::derive(&created.vk, &created.header.vault_uuid).unwrap();
    let opened = head::open(&g1, &vsk(), None).unwrap();
    let mut h = opened.header.clone();
    h.generation = 2;
    let g2 = head::seal(
        &h,
        &opened.wraps,
        &keys.catalogue,
        &opened.catalogue,
        &mut rng,
    )
    .unwrap();
    let g2b = head::seal(
        &h,
        &opened.wraps,
        &keys.catalogue,
        &opened.catalogue,
        &mut rng,
    )
    .unwrap();
    assert_ne!(g2, g2b);

    let r1 = check_rollback(None, &g1).unwrap();
    assert_eq!(
        check_rollback(None, &g2).err(),
        Some(FormatError::CounterMissing)
    );
    let r2 = check_rollback(Some(&r1), &g2).unwrap();
    assert_eq!((r1.generation(), r2.generation()), (1, 2));
    // Disposition rangée : LE64(génération) ‖ SHA-256(head) ‖ 8 octets nuls.
    let stored = r2.to_bytes();
    assert_eq!(stored[..8], 2u64.to_le_bytes());
    assert_eq!(
        stored[8..40],
        obsidienne_format::crypto::digest::sha256(&g2)
    );
    assert_eq!(stored[40..], [0; 8]);
    assert_eq!(
        check_rollback(Some(&r2), &g1).err(),
        Some(FormatError::Rollback)
    );
    assert_eq!(
        check_rollback(Some(&r2), &g2b).err(),
        Some(FormatError::Forked)
    );
    assert_eq!(
        check_rollback(Some(&r2), &g2).unwrap().to_bytes(),
        r2.to_bytes()
    );

    let bytes = r2.to_bytes();
    assert_eq!(
        RollbackRecord::from_bytes(&bytes).unwrap().to_bytes(),
        bytes
    );
    let mut bad = bytes;
    bad[47] = 1;
    assert_eq!(
        RollbackRecord::from_bytes(&bad).err(),
        Some(FormatError::Reserved)
    );
}

// ---------------------------------------------------------------- bornes des chiffrés

/// Longueur d'un chiffré remplissé à la borne (accepté jusqu'à l'AEAD) et à
/// la borne + 1 granule (refusé avant).
#[test]
#[cfg_attr(miri, ignore = "AEAD sur 4 Mio : trop lent sous Miri")]
fn sealed_lengths_at_the_bounds() {
    let mut rng = TestRng(40);
    let (_, good, files) = ordinary(&mut rng);
    let opened = head::open(&good, &vsk(), None).unwrap();
    let rec = opened.catalogue.records[0].clone();
    let uuid = opened.header.vault_uuid;
    for (plain, expected) in [
        (64 * 1024, FormatError::Authentication),
        (64 * 1024 + 256, FormatError::BadLength),
    ] {
        let mut file = files[0][..84].to_vec();
        file[80..84].copy_from_slice(&(plain as u32 + 16).to_le_bytes());
        file.resize(84 + plain + 16, 0);
        let mut r = rec.clone();
        r.digest = obsidienne_format::crypto::digest::sha256(&file);
        let got = entry::open_entry(&file, &uuid, &r, &opened.keys.wrap, &mut Budget::new());
        assert_eq!(got.err(), Some(expected), "entrée, clair de {plain}");
    }
    for (plain, expected) in [
        (4 * 1024 * 1024, FormatError::Authentication),
        (4 * 1024 * 1024 + 256, FormatError::BadLength),
    ] {
        let mut head_bytes = good[..252].to_vec();
        head_bytes[248..252].copy_from_slice(&(plain as u32 + 16).to_le_bytes());
        head_bytes.resize(252 + plain + 16, 0);
        assert_eq!(
            head::open(&head_bytes, &vsk(), None).err(),
            Some(expected),
            "catalogue, clair de {plain}"
        );
    }
}

// ---------------------------------------------------------------- plafonds

fn login_with(meta: Meta) -> Catalogue {
    let mut rng = TestRng(50);
    let wrap = Key32::from_bytes([9; 32]);
    let (mut rec, _) = record(1, &mut rng, &wrap, &[5; 16]);
    rec.meta = meta;
    Catalogue {
        settings: Settings::DEFAULT,
        records: vec![rec],
    }
}

fn meta_titled(title: &str) -> Meta {
    Meta {
        title: text(title),
        username: None,
        links: vec![],
        tags: vec![],
    }
}

/// Chaque plafond du format §2.3, à la borne (accepté) et à la borne + 1.
#[test]
fn limits_at_bound_and_bound_plus_one() {
    let enc = |m: Meta| catalogue::encode(&login_with(m)).err();
    // Titre et identifiant : 256 octets.
    assert_eq!(enc(meta_titled(&"t".repeat(256))), None);
    assert_eq!(
        enc(meta_titled(&"t".repeat(257))),
        Some(FormatError::TooLong)
    );
    let mut m = meta_titled("t");
    m.username = Some(text(&"u".repeat(256)));
    assert_eq!(enc(m.clone()), None);
    m.username = Some(text(&"u".repeat(257)));
    assert_eq!(enc(m), Some(FormatError::TooLong));
    // Étiquettes : 16 de 64 octets.
    let mut m = meta_titled("t");
    m.tags = (0..16)
        .map(|i| text(&format!("{i:02}{}", "x".repeat(62))))
        .collect();
    assert_eq!(enc(m.clone()), None);
    m.tags.push(text("zz"));
    assert_eq!(enc(m), Some(FormatError::TooMany));
    let mut m = meta_titled("t");
    m.tags = vec![text(&"x".repeat(65))];
    assert_eq!(enc(m), Some(FormatError::TooLong));

    let body = |b: EntryBody| entry::encode_body(&b).err();
    let secret = |n: usize| SecretBytes::copy_of(&vec![b'a'; n]);
    assert_eq!(
        body(EntryBody {
            password: Some(secret(1024)),
            ..EntryBody::default()
        }),
        None
    );
    assert_eq!(
        body(EntryBody {
            notes: Some(secret(32 * 1024)),
            ..EntryBody::default()
        }),
        None
    );
    assert_eq!(
        body(EntryBody {
            notes: Some(secret(32 * 1024 + 1)),
            ..EntryBody::default()
        }),
        Some(FormatError::TooLong)
    );
    let field = |i: usize, name_len: usize, value_len: usize| Field {
        name: text(&format!("{i:02}{}", "n".repeat(name_len - 2))),
        hidden: false,
        value: secret(value_len),
    };
    let fields = |n: usize| (0..n).map(|i| field(i, 64, 1024)).collect::<Vec<_>>();
    assert_eq!(
        body(EntryBody {
            fields: fields(32),
            ..EntryBody::default()
        }),
        None
    );
    assert_eq!(
        body(EntryBody {
            fields: fields(33),
            ..EntryBody::default()
        }),
        Some(FormatError::TooMany)
    );
    assert_eq!(
        body(EntryBody {
            fields: vec![field(0, 65, 1)],
            ..EntryBody::default()
        }),
        Some(FormatError::TooLong)
    );
    assert_eq!(
        body(EntryBody {
            fields: vec![field(0, 8, 1025)],
            ..EntryBody::default()
        }),
        Some(FormatError::TooLong)
    );
    let totp = |len: usize| EntryBody {
        totp: Some(Totp {
            algorithm: TotpAlgorithm::Sha1,
            digits: 8,
            period: 300,
            secret: secret(len),
        }),
        ..EntryBody::default()
    };
    assert_eq!(body(totp(64)), None);
    assert_eq!(body(totp(1)), None);
    assert_eq!(body(totp(0)), Some(FormatError::BadTotp));
}

#[test]
#[cfg_attr(miri, ignore = "4 096 enregistrements : trop lent sous Miri")]
fn entries_up_to_4096() {
    let mut rng = TestRng(51);
    let wrap = Key32::from_bytes([9; 32]);
    let (base, _) = record(1, &mut rng, &wrap, &[5; 16]);
    let records: Vec<Record> = (0..4096u16)
        .map(|i| {
            let mut r = base.clone();
            r.id = [0; 16];
            r.id[14..16].copy_from_slice(&(i + 1).to_be_bytes());
            r
        })
        .collect();
    let mut cat = Catalogue {
        settings: Settings::DEFAULT,
        records,
    };
    assert!(catalogue::encode(&cat).is_ok());
    let mut extra = base.clone();
    extra.id = [0xff; 16];
    cat.records.push(extra);
    assert_eq!(catalogue::encode(&cat).err(), Some(FormatError::TooMany));
}

#[test]
fn debug_and_display_hide_nothing_they_should_not() {
    let t = text("titre confidentiel");
    let shown = format!("{t:?}");
    assert_eq!(shown, "Text(18 octets)");
    assert_eq!(FormatError::BadMagic.to_string(), "BadMagic");
    assert_eq!(
        FormatError::Crypto(obsidienne_format::crypto::CryptoError::Random).to_string(),
        "Crypto(Random)"
    );
}

#[test]
fn entry_file_names() {
    let mut id = [0u8; 16];
    id[0] = 0xab;
    id[15] = 0x01;
    assert_eq!(
        entry::file_name(&id, 0x2a),
        "e/ab000000000000000000000000000001-000000000000002a"
    );
    assert_eq!(
        entry::file_name(&[0xff; 16], u64::MAX),
        "e/ffffffffffffffffffffffffffffffff-ffffffffffffffff"
    );
}
