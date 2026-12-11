//! Catalogue (format §5.3) : réglages et un enregistrement par entrée, avec
//! l'empreinte du fichier, la clé d'entrée enveloppée et les métadonnées.
//!
//! L'encodeur écrit puis **redécode** ce qu'il a écrit : les règles n'ont
//! qu'une source, le décodeur, et tout ce qui s'encode se décode.

use alloc::vec::Vec;
use obsidienne_crypto::SecretBytes;

use crate::limits::{
    INACTIVITY_MAX, INACTIVITY_MIN, MAX_ENTRIES, MAX_LINKS, MAX_TAG, MAX_TAGS, MAX_TITLE,
    MAX_USERNAME,
};
use crate::reader::Reader;
use crate::text::{Text, check_app_id, check_origin, check_text};
use crate::writer::{put_u16, put_u32, put_u64, u8_len, u16_len, u32_len};
use crate::{Budget, FormatError};

/// Identifiant d'entrée (128 bits aléatoires, jamais nul).
pub type EntryId = [u8; 16];

/// Réglages du coffre.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Settings {
    /// Verrouillage après tant de secondes sans demande (60 à 86 400).
    pub inactivity_s: u32,
    /// Copie des secrets dans le presse-papiers permise (faux par défaut, D17).
    pub clipboard: bool,
}

impl Settings {
    /// Réglages d'un coffre neuf : 5 min, presse-papiers coupé.
    pub const DEFAULT: Self = Self {
        inactivity_s: 300,
        clipboard: false,
    };
}

/// Genre d'une entrée.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// Identifiant de site ou d'application.
    Login,
    /// Note sécurisée.
    Note,
}

impl Kind {
    fn code(self) -> u8 {
        match self {
            Self::Login => 1,
            Self::Note => 2,
        }
    }

    fn from_code(code: u8) -> Result<Self, FormatError> {
        match code {
            1 => Ok(Self::Login),
            2 => Ok(Self::Note),
            // Clé SSH (O.6) et clé d'accès (plus tard) : réservés en v1.
            3 | 4 => Err(FormatError::Reserved),
            _ => Err(FormatError::UnknownKind),
        }
    }
}

/// Lien d'une entrée (conception D3).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Link {
    /// Identité d'application (id Géode).
    App(Text),
    /// Origine web exacte.
    Web(Text),
}

impl Link {
    fn code(&self) -> u8 {
        match self {
            Self::App(_) => 1,
            Self::Web(_) => 2,
        }
    }

    fn text(&self) -> &Text {
        match self {
            Self::App(t) | Self::Web(t) => t,
        }
    }
}

/// Métadonnées d'une entrée (chiffrées avec le catalogue).
#[derive(Clone, Debug)]
pub struct Meta {
    /// Titre (obligatoire).
    pub title: Text,
    /// Identifiant.
    pub username: Option<Text>,
    /// Liens, triés par (genre, octets), sans doublon.
    pub links: Vec<Link>,
    /// Étiquettes, triées par octets, sans doublon.
    pub tags: Vec<Text>,
}

/// Enregistrement d'une entrée.
#[derive(Clone, Debug)]
pub struct Record {
    /// Identifiant.
    pub id: EntryId,
    /// Version (≥ 1) : le fichier est `e/<id>-<version>`.
    pub version: u64,
    /// SHA-256 du fichier d'entrée entier.
    pub digest: [u8; 32],
    /// Nonce de l'enveloppe de la clé d'entrée.
    pub ek_nonce: [u8; 24],
    /// Clé d'entrée enveloppée sous K_wrap.
    pub ek_sealed: [u8; 48],
    /// Genre.
    pub kind: Kind,
    /// Création, en secondes UTC depuis 1970.
    pub created: u64,
    /// Dernière modification (≥ `created`).
    pub modified: u64,
    /// Métadonnées.
    pub meta: Meta,
}

/// Catalogue du coffre.
#[derive(Clone, Debug)]
pub struct Catalogue {
    /// Réglages.
    pub settings: Settings,
    /// Enregistrements, `id` strictement croissants.
    pub records: Vec<Record>,
}

const TAG_TITLE: u16 = 1;
const TAG_USERNAME: u16 = 2;
const TAG_LINKS: u16 = 3;
const TAG_TAGS: u16 = 4;
/// Taille minimale d'un enregistrement (métadonnées vides) : borne la
/// réservation avant lecture. Identifiant 16, version 8, empreinte 32,
/// nonce 24, enveloppe 48, genre et drapeaux 4, dates 8 + 8, longueur des
/// métadonnées 4 (test `bornes_allocation::reservation_suivant_le_reste`).
const MIN_RECORD: usize = 152;

/// Encode le corps du catalogue (non remplissé).
///
/// # Errors
/// Toute règle du format violée par `catalogue`, avec sa variante.
pub fn encode(catalogue: &Catalogue) -> Result<SecretBytes, FormatError> {
    let mut out = Vec::new();
    put_u32(&mut out, catalogue.settings.inactivity_s);
    put_u32(&mut out, u32::from(catalogue.settings.clipboard));
    put_u32(&mut out, u32_len(catalogue.records.len())?);
    for r in &catalogue.records {
        out.extend_from_slice(&r.id);
        put_u64(&mut out, r.version);
        out.extend_from_slice(&r.digest);
        out.extend_from_slice(&r.ek_nonce);
        out.extend_from_slice(&r.ek_sealed);
        out.extend_from_slice(&[r.kind.code(), 0, 0, 0]);
        put_u64(&mut out, r.created);
        put_u64(&mut out, r.modified);
        let meta = encode_meta(&r.meta)?;
        put_u32(&mut out, u32_len(meta.len())?);
        out.extend_from_slice(&meta);
    }
    let out = SecretBytes::new(out);
    decode(out.expose(), &mut Budget::new())?;
    Ok(out)
}

fn section(out: &mut Vec<u8>, tag: u16, value: &[u8]) -> Result<(), FormatError> {
    put_u16(out, tag);
    put_u16(out, u16_len(value.len())?);
    out.extend_from_slice(value);
    Ok(())
}

fn encode_meta(meta: &Meta) -> Result<Vec<u8>, FormatError> {
    let mut out = Vec::new();
    section(&mut out, TAG_TITLE, meta.title.as_bytes())?;
    if let Some(user) = &meta.username {
        section(&mut out, TAG_USERNAME, user.as_bytes())?;
    }
    if !meta.links.is_empty() {
        let mut value = Vec::new();
        put_u16(&mut value, u16_len(meta.links.len())?);
        for link in &meta.links {
            value.push(link.code());
            value.push(u8_len(link.text().as_bytes().len())?);
            value.extend_from_slice(link.text().as_bytes());
        }
        section(&mut out, TAG_LINKS, &value)?;
    }
    if !meta.tags.is_empty() {
        let mut value = alloc::vec![u8_len(meta.tags.len())?];
        for tag in &meta.tags {
            value.push(u8_len(tag.as_bytes().len())?);
            value.extend_from_slice(tag.as_bytes());
        }
        section(&mut out, TAG_TAGS, &value)?;
    }
    Ok(out)
}

/// Décode le corps du catalogue (après `unpad`).
///
/// # Errors
/// La variante de la première règle violée.
pub fn decode(bytes: &[u8], budget: &mut Budget) -> Result<Catalogue, FormatError> {
    let mut r = Reader::new(bytes);
    let inactivity_s = r.u32()?;
    let flags = r.u32()?;
    if flags & !1 != 0 {
        return Err(FormatError::UnknownFlags);
    }
    if !(INACTIVITY_MIN..=INACTIVITY_MAX).contains(&inactivity_s) {
        return Err(FormatError::BadSettings);
    }
    let settings = Settings {
        inactivity_s,
        clipboard: flags == 1,
    };
    let count = usize::try_from(r.u32()?).map_err(|_| FormatError::TooMany)?;
    if count > MAX_ENTRIES {
        return Err(FormatError::TooMany);
    }
    let mut records = Vec::with_capacity(count.min(r.remaining() / MIN_RECORD));
    let mut previous: Option<EntryId> = None;
    for _ in 0..count {
        budget.spend()?;
        let record = decode_record(&mut r, budget)?;
        if record.id == [0; 16] {
            return Err(FormatError::Reserved);
        }
        if previous.is_some_and(|p| p >= record.id) {
            return Err(FormatError::Order);
        }
        previous = Some(record.id);
        records.push(record);
    }
    r.finish()?;
    Ok(Catalogue { settings, records })
}

fn decode_record(r: &mut Reader<'_>, budget: &mut Budget) -> Result<Record, FormatError> {
    let id = r.array()?;
    let version = r.u64()?;
    let digest = r.array()?;
    let ek_nonce = r.array()?;
    let ek_sealed = r.array()?;
    let kind = Kind::from_code(r.u8()?)?;
    if r.u8()? != 0 {
        return Err(FormatError::UnknownFlags);
    }
    if r.u16()? != 0 {
        return Err(FormatError::Reserved);
    }
    let created = r.u64()?;
    let modified = r.u64()?;
    if version == 0 {
        return Err(FormatError::BadVersion);
    }
    if modified < created {
        return Err(FormatError::BadTime);
    }
    let len = r.u32()?;
    let meta = decode_meta(r.take_len(len)?, budget)?;
    Ok(Record {
        id,
        version,
        digest,
        ek_nonce,
        ek_sealed,
        kind,
        created,
        modified,
        meta,
    })
}

fn decode_meta(bytes: &[u8], budget: &mut Budget) -> Result<Meta, FormatError> {
    let mut r = Reader::new(bytes);
    let mut last = 0u16;
    let (mut title, mut username, mut links, mut tags) = (None, None, Vec::new(), Vec::new());
    while !r.is_empty() {
        budget.spend()?;
        let tag = r.u16()?;
        let len = r.u16()?;
        let value = r.take(usize::from(len))?;
        if tag <= last {
            return Err(FormatError::Order);
        }
        last = tag;
        match tag {
            TAG_TITLE => title = Some(Text::new(check_text(value, MAX_TITLE, false)?)?),
            TAG_USERNAME => username = Some(Text::new(check_text(value, MAX_USERNAME, false)?)?),
            TAG_LINKS => links = decode_links(value, budget)?,
            TAG_TAGS => tags = decode_tags(value, budget)?,
            _ => return Err(FormatError::UnknownSection),
        }
    }
    Ok(Meta {
        title: title.ok_or(FormatError::Missing)?,
        username,
        links,
        tags,
    })
}

fn decode_links(bytes: &[u8], budget: &mut Budget) -> Result<Vec<Link>, FormatError> {
    let mut r = Reader::new(bytes);
    let n = usize::from(r.u16()?);
    if n == 0 {
        return Err(FormatError::Empty);
    }
    if n > MAX_LINKS {
        return Err(FormatError::TooMany);
    }
    let mut links: Vec<Link> = Vec::with_capacity(n);
    for _ in 0..n {
        budget.spend()?;
        let code = r.u8()?;
        let len = r.u8()?;
        let value = r.take(usize::from(len))?;
        let as_text = || core::str::from_utf8(value).map_err(|_| FormatError::BadLink);
        let link = match code {
            1 => {
                check_app_id(value)?;
                Link::App(Text::new(as_text()?)?)
            }
            2 => {
                check_origin(value)?;
                Link::Web(Text::new(as_text()?)?)
            }
            _ => return Err(FormatError::BadLink),
        };
        if links.last().is_some_and(|prev| *prev >= link) {
            return Err(FormatError::Order);
        }
        links.push(link);
    }
    r.finish()?;
    Ok(links)
}

fn decode_tags(bytes: &[u8], budget: &mut Budget) -> Result<Vec<Text>, FormatError> {
    let mut r = Reader::new(bytes);
    let n = usize::from(r.u8()?);
    if n == 0 {
        return Err(FormatError::Empty);
    }
    if n > MAX_TAGS {
        return Err(FormatError::TooMany);
    }
    let mut tags: Vec<Text> = Vec::with_capacity(n);
    for _ in 0..n {
        budget.spend()?;
        let len = r.u8()?;
        let tag = Text::new(check_text(r.take(usize::from(len))?, MAX_TAG, false)?)?;
        if tags
            .last()
            .is_some_and(|prev| prev.as_bytes() >= tag.as_bytes())
        {
            return Err(FormatError::Order);
        }
        tags.push(tag);
    }
    r.finish()?;
    Ok(tags)
}
