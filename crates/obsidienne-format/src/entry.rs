//! Fichiers d'entrée (format §5.4) : en-tête en clair, corps chiffré sous
//! la clé d'entrée EK ; enveloppe d'EK sous K_wrap (§5.3).

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use obsidienne_crypto::aead::{self, NONCE_LEN, TAG_LEN};
use obsidienne_crypto::digest::{ct_eq, sha256};
use obsidienne_crypto::{Key32, RandomSource, SecretBytes};
use zeroize::Zeroizing;

use crate::catalogue::{EntryId, Kind, Record};
use crate::limits::{
    MAX_ENTRY_PLAIN, MAX_FIELD_NAME, MAX_FIELD_VALUE, MAX_FIELDS, MAX_NOTES, MAX_PASSWORD,
    MAX_TOTP_SECRET, PAD,
};
use crate::reader::Reader;
use crate::text::{Text, check_text};
use crate::writer::{put_u16, put_u32, put_u64, u8_len, u16_len, u32_len};
use crate::{Budget, FormatError, pad};

/// Magique d'un fichier d'entrée.
pub const MAGIC: &[u8; 8] = b"OBSENTRY";
/// Étiquette des données associées de l'enveloppe d'EK.
const EK_LABEL: &[u8; 8] = b"OBSEKWRP";
/// Taille de l'en-tête en clair d'un fichier d'entrée.
pub const HEADER_LEN: usize = 84;

/// Algorithme d'un TOTP.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TotpAlgorithm {
    /// HMAC-SHA-1.
    Sha1,
    /// HMAC-SHA-256.
    Sha256,
    /// HMAC-SHA-512.
    Sha512,
}

/// Réglage TOTP (codes calculés à O.3).
#[derive(Debug)]
pub struct Totp {
    /// Algorithme.
    pub algorithm: TotpAlgorithm,
    /// Chiffres (6 à 8).
    pub digits: u8,
    /// Période en secondes (15 à 300).
    pub period: u16,
    /// Graine (1 à 64 octets).
    pub secret: SecretBytes,
}

/// Champ personnel.
#[derive(Debug)]
pub struct Field {
    /// Nom.
    pub name: Text,
    /// Masqué à l'affichage.
    pub hidden: bool,
    /// Valeur (0 à 1 024 octets UTF-8).
    pub value: SecretBytes,
}

/// Corps d'une entrée : ses secrets.
#[derive(Debug, Default)]
pub struct EntryBody {
    /// Mot de passe.
    pub password: Option<SecretBytes>,
    /// Notes.
    pub notes: Option<SecretBytes>,
    /// TOTP.
    pub totp: Option<Totp>,
    /// Champs personnels, triés par nom, sans doublon.
    pub fields: Vec<Field>,
}

const TAG_PASSWORD: u16 = 1;
const TAG_NOTES: u16 = 2;
const TAG_TOTP: u16 = 3;
const TAG_FIELDS: u16 = 4;
const TAG_SSH: u16 = 5;
const TAG_PASSKEY: u16 = 6;

fn section(out: &mut Vec<u8>, tag: u16, value: &[u8]) -> Result<(), FormatError> {
    put_u16(out, tag);
    put_u32(out, u32_len(value.len())?);
    out.extend_from_slice(value);
    Ok(())
}

/// Encode le corps (non remplissé), puis le redécode pour en vérifier les
/// règles.
///
/// # Errors
/// Toute règle du format violée, avec sa variante.
pub fn encode_body(body: &EntryBody) -> Result<SecretBytes, FormatError> {
    // Capacité réservée d'avance : une réallocation laisserait une copie
    // des secrets dans le tas libéré, sans effacement.
    let mut buf = Zeroizing::new(Vec::with_capacity(MAX_ENTRY_PLAIN));
    if let Some(p) = &body.password {
        section(&mut buf, TAG_PASSWORD, p.expose())?;
    }
    if let Some(n) = &body.notes {
        section(&mut buf, TAG_NOTES, n.expose())?;
    }
    if let Some(t) = &body.totp {
        let algo = match t.algorithm {
            TotpAlgorithm::Sha1 => 1,
            TotpAlgorithm::Sha256 => 2,
            TotpAlgorithm::Sha512 => 3,
        };
        let mut raw = Zeroizing::new(Vec::with_capacity(5 + MAX_TOTP_SECRET));
        raw.extend_from_slice(&[algo, t.digits]);
        put_u16(&mut raw, t.period);
        raw.push(u8_len(t.secret.len()).map_err(|_| FormatError::BadTotp)?);
        raw.extend_from_slice(t.secret.expose());
        section(&mut buf, TAG_TOTP, &raw)?;
    }
    if !body.fields.is_empty() {
        let n = u8_len(body.fields.len()).map_err(|_| FormatError::TooMany)?;
        let mut raw = Zeroizing::new(Vec::with_capacity(MAX_ENTRY_PLAIN));
        raw.push(n);
        for f in &body.fields {
            raw.push(u8_len(f.name.as_bytes().len())?);
            raw.extend_from_slice(f.name.as_bytes());
            raw.push(u8::from(f.hidden));
            put_u16(&mut raw, u16_len(f.value.len())?);
            raw.extend_from_slice(f.value.expose());
        }
        section(&mut buf, TAG_FIELDS, &raw)?;
    }
    let out = SecretBytes::new(core::mem::take(&mut *buf));
    decode_body(out.expose(), &mut Budget::new())?;
    Ok(out)
}

fn secret_text(value: &[u8], max: usize, newlines: bool) -> Result<SecretBytes, FormatError> {
    if value.is_empty() {
        return Err(FormatError::Empty);
    }
    if value.len() > max {
        return Err(FormatError::TooLong);
    }
    if newlines {
        check_text(value, max, true)?;
    } else {
        core::str::from_utf8(value).map_err(|_| FormatError::BadText)?;
    }
    Ok(SecretBytes::copy_of(value))
}

/// Décode le corps (après `unpad`).
///
/// # Errors
/// La variante de la première règle violée.
pub fn decode_body(bytes: &[u8], budget: &mut Budget) -> Result<EntryBody, FormatError> {
    let mut r = Reader::new(bytes);
    let mut last = 0u16;
    let mut body = EntryBody::default();
    while !r.is_empty() {
        budget.spend()?;
        let tag = r.u16()?;
        let len = r.u32()?;
        let value = r.take_len(len)?;
        if tag <= last {
            return Err(FormatError::Order);
        }
        last = tag;
        match tag {
            TAG_PASSWORD => body.password = Some(secret_text(value, MAX_PASSWORD, false)?),
            TAG_NOTES => body.notes = Some(secret_text(value, MAX_NOTES, true)?),
            TAG_TOTP => body.totp = Some(decode_totp(value)?),
            TAG_FIELDS => body.fields = decode_fields(value, budget)?,
            TAG_SSH | TAG_PASSKEY => return Err(FormatError::Reserved),
            _ => return Err(FormatError::UnknownSection),
        }
    }
    Ok(body)
}

fn decode_totp(value: &[u8]) -> Result<Totp, FormatError> {
    let mut r = Reader::new(value);
    let algorithm = match r.u8().map_err(|_| FormatError::BadTotp)? {
        1 => TotpAlgorithm::Sha1,
        2 => TotpAlgorithm::Sha256,
        3 => TotpAlgorithm::Sha512,
        _ => return Err(FormatError::BadTotp),
    };
    let digits = r.u8().map_err(|_| FormatError::BadTotp)?;
    let period = r.u16().map_err(|_| FormatError::BadTotp)?;
    let len = usize::from(r.u8().map_err(|_| FormatError::BadTotp)?);
    let secret = r.take(len).map_err(|_| FormatError::BadTotp)?;
    let ok = (6..=8).contains(&digits)
        && (15..=300).contains(&period)
        && (1..=MAX_TOTP_SECRET).contains(&len)
        && r.is_empty();
    if !ok {
        return Err(FormatError::BadTotp);
    }
    Ok(Totp {
        algorithm,
        digits,
        period,
        secret: SecretBytes::copy_of(secret),
    })
}

fn decode_fields(value: &[u8], budget: &mut Budget) -> Result<Vec<Field>, FormatError> {
    let mut r = Reader::new(value);
    let n = usize::from(r.u8()?);
    if n == 0 {
        return Err(FormatError::Empty);
    }
    if n > MAX_FIELDS {
        return Err(FormatError::TooMany);
    }
    let mut fields: Vec<Field> = Vec::with_capacity(n);
    for _ in 0..n {
        budget.spend()?;
        let name_len = usize::from(r.u8()?);
        let name = Text::new(check_text(r.take(name_len)?, MAX_FIELD_NAME, false)?)?;
        let hidden = match r.u8()? {
            0 => false,
            1 => true,
            _ => return Err(FormatError::BadField),
        };
        let value_len = usize::from(r.u16()?);
        if value_len > MAX_FIELD_VALUE {
            return Err(FormatError::TooLong);
        }
        let value = r.take(value_len)?;
        core::str::from_utf8(value).map_err(|_| FormatError::BadText)?;
        if fields
            .last()
            .is_some_and(|prev| prev.name.as_bytes() >= name.as_bytes())
        {
            return Err(FormatError::Order);
        }
        fields.push(Field {
            name,
            hidden,
            value: SecretBytes::copy_of(value),
        });
    }
    r.finish()?;
    Ok(fields)
}

/// Cohérence du corps avec le genre : une note porte des notes, et ni mot de
/// passe ni TOTP.
///
/// # Errors
/// [`FormatError::KindMismatch`].
pub fn check_kind(kind: Kind, body: &EntryBody) -> Result<(), FormatError> {
    match kind {
        Kind::Login => Ok(()),
        Kind::Note if body.notes.is_some() && body.password.is_none() && body.totp.is_none() => {
            Ok(())
        }
        Kind::Note => Err(FormatError::KindMismatch),
    }
}

/// Nom du fichier d'une entrée : `e/<id>-<version>` en hexadécimal minuscule.
#[must_use]
pub fn file_name(id: &EntryId, version: u64) -> String {
    let mut name = String::from("e/");
    for b in id {
        name.push_str(&format!("{b:02x}"));
    }
    name.push_str(&format!("-{version:016x}"));
    name
}

fn ek_aad(vault_uuid: &[u8; 16], id: &EntryId, version: u64) -> [u8; 48] {
    let mut aad = [0u8; 48];
    let mut v = Vec::with_capacity(48);
    v.extend_from_slice(EK_LABEL);
    v.extend_from_slice(vault_uuid);
    v.extend_from_slice(id);
    put_u64(&mut v, version);
    aad.copy_from_slice(&v);
    aad
}

/// Enveloppe EK sous K_wrap ; rend `(ek_nonce, ek_sealed)`.
///
/// # Errors
/// [`FormatError::Crypto`] si l'aléa manque.
pub fn wrap_entry_key(
    wrap: &Key32,
    vault_uuid: &[u8; 16],
    id: &EntryId,
    version: u64,
    ek: &Key32,
    rng: &mut dyn RandomSource,
) -> Result<([u8; NONCE_LEN], [u8; 48]), FormatError> {
    let nonce = nonce(rng)?;
    let sealed = aead::seal(wrap, &nonce, &ek_aad(vault_uuid, id, version), ek.expose())?;
    let mut out = [0u8; 48];
    out.copy_from_slice(sealed.get(..48).ok_or(FormatError::BadLength)?);
    Ok((nonce, out))
}

/// Ouvre l'enveloppe d'EK d'un enregistrement.
///
/// # Errors
/// [`FormatError::Authentication`].
pub fn unwrap_entry_key(
    wrap: &Key32,
    vault_uuid: &[u8; 16],
    record: &Record,
) -> Result<Key32, FormatError> {
    let aad = ek_aad(vault_uuid, &record.id, record.version);
    let plain = aead::open(wrap, &record.ek_nonce, &aad, &record.ek_sealed)?;
    let mut key = [0u8; 32];
    key.copy_from_slice(plain.expose().get(..32).ok_or(FormatError::BadLength)?);
    let key = Key32::from_bytes(key);
    Ok(key)
}

pub(crate) fn nonce(rng: &mut dyn RandomSource) -> Result<[u8; NONCE_LEN], FormatError> {
    let mut n = [0u8; NONCE_LEN];
    rng.fill(&mut n)
        .map_err(|_| FormatError::Crypto(obsidienne_crypto::CryptoError::Random))?;
    Ok(n)
}

/// Écrit le fichier d'une entrée.
///
/// # Errors
/// Toute règle du corps violée ; [`FormatError::Crypto`] si l'aléa manque.
pub fn seal_entry(
    vault_uuid: &[u8; 16],
    id: &EntryId,
    version: u64,
    ek: &Key32,
    body: &EntryBody,
    rng: &mut dyn RandomSource,
) -> Result<Vec<u8>, FormatError> {
    let encoded = encode_body(body)?;
    let plain = pad::pad(encoded.expose(), MAX_ENTRY_PLAIN)?;
    let mut file = Vec::with_capacity(
        HEADER_LEN
            .saturating_add(plain.len())
            .saturating_add(TAG_LEN),
    );
    file.extend_from_slice(MAGIC);
    put_u16(&mut file, 1);
    put_u16(&mut file, 0);
    put_u32(&mut file, 0);
    file.extend_from_slice(vault_uuid);
    file.extend_from_slice(id);
    put_u64(&mut file, version);
    file.extend_from_slice(&nonce(rng)?);
    put_u32(&mut file, u32_len(plain.len().saturating_add(TAG_LEN))?);
    let sealed = aead::seal(ek, &header_nonce(&file)?, &file, plain.expose())?;
    file.extend_from_slice(&sealed);
    Ok(file)
}

fn header_nonce(file: &[u8]) -> Result<[u8; NONCE_LEN], FormatError> {
    let mut n = [0u8; NONCE_LEN];
    n.copy_from_slice(file.get(56..80).ok_or(FormatError::Truncated)?);
    Ok(n)
}

/// Ouvre le fichier d'une entrée sous l'enregistrement qui la cite :
/// empreinte comparée **avant** tout déchiffrement, puis en-tête, clé, corps.
///
/// # Errors
/// La variante de la première règle violée.
pub fn open_entry(
    file: &[u8],
    vault_uuid: &[u8; 16],
    record: &Record,
    wrap: &Key32,
    budget: &mut Budget,
) -> Result<EntryBody, FormatError> {
    if !ct_eq(&sha256(file), &record.digest) {
        return Err(FormatError::DigestMismatch);
    }
    let mut r = Reader::new(file);
    if &r.array::<8>()? != MAGIC {
        return Err(FormatError::BadMagic);
    }
    if r.u16()? != 1 {
        return Err(FormatError::UnsupportedVersion);
    }
    if r.u16()? != 0 {
        return Err(FormatError::UnknownFlags);
    }
    if r.u32()? != 0 {
        return Err(FormatError::Reserved);
    }
    if &r.array::<16>()? != vault_uuid {
        return Err(FormatError::WrongVault);
    }
    if r.array::<16>()? != record.id || r.u64()? != record.version {
        return Err(FormatError::WrongEntry);
    }
    let nonce = r.array::<NONCE_LEN>()?;
    let len = usize::try_from(r.u32()?).map_err(|_| FormatError::BadLength)?;
    check_sealed_len(len, MAX_ENTRY_PLAIN)?;
    let sealed = r.take(len)?;
    r.finish()?;
    let ek = unwrap_entry_key(wrap, vault_uuid, record)?;
    let aad = file.get(..HEADER_LEN).ok_or(FormatError::Truncated)?;
    let plain = aead::open(&ek, &nonce, aad, sealed)?;
    let body = decode_body(pad::unpad(plain.expose())?, budget)?;
    check_kind(record.kind, &body)?;
    Ok(body)
}

/// Longueur d'un chiffré remplissé : `n − 16` multiple de 256, ≥ 256, ≤ `max`.
pub(crate) fn check_sealed_len(len: usize, max: usize) -> Result<(), FormatError> {
    let plain = len.checked_sub(TAG_LEN).ok_or(FormatError::BadLength)?;
    if plain < PAD || plain % PAD != 0 || plain > max {
        return Err(FormatError::BadLength);
    }
    Ok(())
}
