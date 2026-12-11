//! Fichier `head` (format §5.1) : en-tête en clair, enveloppes de VK (par la
//! session, et par la clé de récupération d'un coffre renforcé), catalogue
//! chiffré. Ordre des vérifications fixé : tout ce qui est en clair est
//! vérifié avant le moindre Argon2id ou déchiffrement (V18).

use crate::keys::{self, VaultKeys};
use alloc::vec::Vec;
use onyx_crypto::aead::{self, NONCE_LEN};
use onyx_crypto::{CryptoError, KdfParams, Key32, RandomSource, argon};

use crate::catalogue::{self, Catalogue};
use crate::entry::{check_sealed_len, nonce};
use crate::limits::MAX_CATALOGUE_PLAIN;
use crate::reader::Reader;
use crate::writer::{put_u16, put_u32, put_u64, u32_len};
use crate::{Budget, FormatError, pad};

/// Magique de `head`.
pub const MAGIC: &[u8; 8] = b"OBSIDIEN";
/// Version du format.
pub const VERSION: u16 = 1;
/// Position du catalogue chiffré (taille de la partie fixe).
pub const CATALOGUE_OFFSET: usize = 252;
/// Taille de l'en-tête en clair (jusqu'au sel inclus).
pub const PLAIN_LEN: usize = 80;
const FLAG_REINFORCED: u16 = 1;
const FLAG_RECOVERY: u16 = 2;
const VK_LABEL: &[u8; 8] = b"OBSVKWRP";
const RECOVERY_LABEL: &[u8; 8] = b"OBSRECOV";

/// Paramètres d'un coffre renforcé.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reinforcement {
    /// Paramètres d'Argon2id.
    pub params: KdfParams,
    /// Sel d'Argon2id (jamais nul).
    pub salt: [u8; 16],
    /// Une clé de récupération existe (format §5.1.1).
    pub recovery: bool,
}

/// En-tête en clair.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeadHeader {
    /// Identifiant du coffre (jamais nul).
    pub vault_uuid: [u8; 16],
    /// Génération (≥ 1), croît à chaque écriture.
    pub generation: u64,
    /// Renforcement, s'il y en a un.
    pub reinforced: Option<Reinforcement>,
}

impl HeadHeader {
    /// Drapeaux de l'en-tête.
    #[must_use]
    pub fn flags(&self) -> u16 {
        match &self.reinforced {
            None => 0,
            Some(r) if r.recovery => FLAG_REINFORCED | FLAG_RECOVERY,
            Some(_) => FLAG_REINFORCED,
        }
    }

    fn plain(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(PLAIN_LEN);
        out.extend_from_slice(MAGIC);
        put_u16(&mut out, VERSION);
        put_u16(&mut out, self.flags());
        put_u32(&mut out, 0);
        out.extend_from_slice(&self.vault_uuid);
        put_u64(&mut out, self.generation);
        match &self.reinforced {
            Some(r) => {
                put_u32(&mut out, r.params.m_kib());
                put_u32(&mut out, r.params.t());
                put_u32(&mut out, r.params.p());
                out.extend_from_slice(&[0; 12]);
                out.extend_from_slice(&r.salt);
            }
            None => out.extend_from_slice(&[0; 40]),
        }
        out
    }

    /// Données associées d'une enveloppe de VK : étiquette ‖ en-tête sans la
    /// génération (`W`, format §5.1).
    fn wrap_aad(&self, label: &[u8; 8]) -> Vec<u8> {
        let plain = self.plain();
        let mut aad = Vec::with_capacity(8 + PLAIN_LEN - 8);
        aad.extend_from_slice(label);
        aad.extend_from_slice(plain.get(..32).unwrap_or_default());
        aad.extend_from_slice(plain.get(40..).unwrap_or_default());
        aad
    }
}

/// Enveloppes de VK, recopiées telles quelles d'une écriture à l'autre.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Wraps {
    /// Nonce de l'enveloppe par la session.
    pub vk_nonce: [u8; NONCE_LEN],
    /// VK sous VWK.
    pub vk_sealed: [u8; 48],
    /// VK sous RWK (coffre renforcé avec récupération).
    pub recovery: Option<([u8; NONCE_LEN], [u8; 48])>,
}

/// Demande de renforcement à la création.
pub struct Reinforce<'a> {
    /// Paramètres d'Argon2id.
    pub params: KdfParams,
    /// Phrase du coffre (normalisée par le chemin de saisie, Q12).
    pub passphrase: &'a [u8],
    /// Tirer une clé de récupération.
    pub recovery: bool,
}

/// Coffre créé : à sceller par [`seal`] avec un catalogue.
#[derive(Debug)]
pub struct Created {
    /// En-tête (génération 1).
    pub header: HeadHeader,
    /// Enveloppes.
    pub wraps: Wraps,
    /// Clé du coffre.
    pub vk: Key32,
    /// Clé de récupération, à montrer une fois puis oublier.
    pub recovery_key: Option<Key32>,
}

fn wrap(
    key: &Key32,
    aad: &[u8],
    vk: &Key32,
    rng: &mut dyn RandomSource,
) -> Result<([u8; NONCE_LEN], [u8; 48]), FormatError> {
    let n = nonce(rng)?;
    let bytes = *n.bytes();
    let sealed = aead::seal(key, n, aad, vk.expose())?;
    let mut out = [0u8; 48];
    out.copy_from_slice(sealed.get(..48).ok_or(FormatError::BadLength)?);
    Ok((bytes, out))
}

fn unwrap(
    key: &Key32,
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    sealed: &[u8; 48],
) -> Result<Key32, FormatError> {
    let plain = aead::open(key, nonce, aad, sealed)?;
    let mut vk = [0u8; 32];
    vk.copy_from_slice(plain.expose().get(..32).ok_or(FormatError::BadLength)?);
    Ok(Key32::from_bytes(vk))
}

/// Crée un coffre : `vault_uuid`, VK, sel et clé de récupération tirés de
/// `rng`.
///
/// # Errors
/// [`FormatError::Crypto`] si l'aléa ou Argon2id échoue.
pub fn create(
    vsk: &Key32,
    reinforce: Option<&Reinforce<'_>>,
    rng: &mut dyn RandomSource,
) -> Result<Created, FormatError> {
    let mut vault_uuid = [0u8; 16];
    rng.fill(&mut vault_uuid)
        .map_err(|_| FormatError::Crypto(CryptoError::Random))?;
    if vault_uuid == [0; 16] {
        return Err(FormatError::Crypto(CryptoError::Random));
    }
    let vk = Key32::random(rng)?;
    let Some(reinforce) = reinforce else {
        let header = HeadHeader {
            vault_uuid,
            generation: 1,
            reinforced: None,
        };
        let vwk = keys::vwk(vsk, &vault_uuid, header.flags(), None)?;
        let (vk_nonce, vk_sealed) = wrap(&vwk, &header.wrap_aad(VK_LABEL), &vk, rng)?;
        let wraps = Wraps {
            vk_nonce,
            vk_sealed,
            recovery: None,
        };
        return Ok(Created {
            header,
            wraps,
            vk,
            recovery_key: None,
        });
    };
    let mut salt = [0u8; 16];
    rng.fill(&mut salt)
        .map_err(|_| FormatError::Crypto(CryptoError::Random))?;
    if salt == [0; 16] {
        return Err(FormatError::Crypto(CryptoError::Random));
    }
    let header = HeadHeader {
        vault_uuid,
        generation: 1,
        reinforced: Some(Reinforcement {
            params: reinforce.params,
            salt,
            recovery: reinforce.recovery,
        }),
    };
    let r = argon::argon2id(&reinforce.params, reinforce.passphrase, &salt)?;
    let vwk = keys::vwk(vsk, &vault_uuid, header.flags(), Some(&r))?;
    let (vk_nonce, vk_sealed) = wrap(&vwk, &header.wrap_aad(VK_LABEL), &vk, rng)?;
    let (recovery, recovery_key) = if reinforce.recovery {
        let rk = Key32::random(rng)?;
        let rwk = keys::rwk(vsk, &vault_uuid, &rk)?;
        let slot = wrap(&rwk, &header.wrap_aad(RECOVERY_LABEL), &vk, rng)?;
        (Some(slot), Some(rk))
    } else {
        (None, None)
    };
    Ok(Created {
        header,
        wraps: Wraps {
            vk_nonce,
            vk_sealed,
            recovery,
        },
        vk,
        recovery_key,
    })
}

struct Parsed<'a> {
    header: HeadHeader,
    wraps: Wraps,
    cat_nonce: [u8; NONCE_LEN],
    cat_sealed: &'a [u8],
}

fn parse(head: &[u8]) -> Result<Parsed<'_>, FormatError> {
    let mut r = Reader::new(head);
    if &r.array::<8>()? != MAGIC {
        return Err(FormatError::BadMagic);
    }
    if r.u16()? != VERSION {
        return Err(FormatError::UnsupportedVersion);
    }
    let flags = r.u16()?;
    if flags & !(FLAG_REINFORCED | FLAG_RECOVERY) != 0 {
        return Err(FormatError::UnknownFlags);
    }
    if flags & FLAG_RECOVERY != 0 && flags & FLAG_REINFORCED == 0 {
        return Err(FormatError::FlagConflict);
    }
    if r.u32()? != 0 {
        return Err(FormatError::Reserved);
    }
    let vault_uuid = r.array::<16>()?;
    if vault_uuid == [0; 16] {
        return Err(FormatError::Reserved);
    }
    let generation = r.u64()?;
    if generation == 0 {
        return Err(FormatError::BadGeneration);
    }
    let (m, t, p) = (r.u32()?, r.u32()?, r.u32()?);
    if r.array::<12>()? != [0; 12] {
        return Err(FormatError::Reserved);
    }
    let salt = r.array::<16>()?;
    let reinforced = if flags & FLAG_REINFORCED == 0 {
        if (m, t, p) != (0, 0, 0) || salt != [0; 16] {
            return Err(FormatError::KdfParams);
        }
        None
    } else {
        let params = KdfParams::new(m, t, p)?;
        if salt == [0; 16] {
            return Err(FormatError::KdfParams);
        }
        Some(Reinforcement {
            params,
            salt,
            recovery: flags & FLAG_RECOVERY != 0,
        })
    };
    let vk_nonce = r.array()?;
    let vk_sealed = r.array()?;
    let rec_nonce: [u8; NONCE_LEN] = r.array()?;
    let rec_sealed: [u8; 48] = r.array()?;
    let recovery = if flags & FLAG_RECOVERY != 0 {
        Some((rec_nonce, rec_sealed))
    } else {
        if rec_nonce != [0; NONCE_LEN] || rec_sealed != [0; 48] {
            return Err(FormatError::Reserved);
        }
        None
    };
    let cat_nonce = r.array()?;
    let len = usize::try_from(r.u32()?).map_err(|_| FormatError::BadLength)?;
    check_sealed_len(len, MAX_CATALOGUE_PLAIN)?;
    let cat_sealed = r.take(len)?;
    r.finish()?;
    Ok(Parsed {
        header: HeadHeader {
            vault_uuid,
            generation,
            reinforced,
        },
        wraps: Wraps {
            vk_nonce,
            vk_sealed,
            recovery,
        },
        cat_nonce,
        cat_sealed,
    })
}

/// Lit et vérifie tout ce qui est en clair dans `head`, sans cryptographie.
///
/// # Errors
/// La variante de la première règle violée.
pub fn read_header(head: &[u8]) -> Result<HeadHeader, FormatError> {
    parse(head).map(|p| p.header)
}

/// Écrit `head` : en-tête, enveloppes recopiées, catalogue scellé sous un
/// nouveau nonce avec tout ce qui le précède en données associées.
///
/// # Errors
/// [`FormatError::FlagConflict`] si les enveloppes ne suivent pas les
/// drapeaux ; toute règle du catalogue violée.
pub fn seal(
    header: &HeadHeader,
    wraps: &Wraps,
    k_cat: &Key32,
    catalogue: &Catalogue,
    rng: &mut dyn RandomSource,
) -> Result<Vec<u8>, FormatError> {
    let recovery_flag = header.reinforced.as_ref().is_some_and(|r| r.recovery);
    if recovery_flag != wraps.recovery.is_some() {
        return Err(FormatError::FlagConflict);
    }
    let body = catalogue::encode(catalogue)?;
    let plain = pad::pad(body.expose(), MAX_CATALOGUE_PLAIN)?;
    let mut out = header.plain();
    out.extend_from_slice(&wraps.vk_nonce);
    out.extend_from_slice(&wraps.vk_sealed);
    let (rn, rs) = wraps.recovery.unwrap_or(([0; NONCE_LEN], [0; 48]));
    out.extend_from_slice(&rn);
    out.extend_from_slice(&rs);
    let cat_nonce = nonce(rng)?;
    out.extend_from_slice(cat_nonce.bytes());
    put_u32(
        &mut out,
        u32_len(plain.len().saturating_add(aead::TAG_LEN))?,
    );
    let sealed = aead::seal(k_cat, cat_nonce, &out, plain.expose())?;
    out.extend_from_slice(&sealed);
    parse(&out)?;
    Ok(out)
}

/// Coffre ouvert.
#[derive(Debug)]
pub struct OpenedHead {
    /// En-tête.
    pub header: HeadHeader,
    /// Enveloppes (à recopier à l'écriture suivante).
    pub wraps: Wraps,
    /// Clé du coffre.
    pub vk: Key32,
    /// K_cat et K_wrap.
    pub keys: VaultKeys,
    /// Catalogue déchiffré et vérifié.
    pub catalogue: Catalogue,
}

fn finish(head: &[u8], parsed: Parsed<'_>, vk: Key32) -> Result<OpenedHead, FormatError> {
    let keys = keys::derive(&vk, &parsed.header.vault_uuid)?;
    let aad = head.get(..CATALOGUE_OFFSET).ok_or(FormatError::Truncated)?;
    let plain = aead::open(&keys.catalogue, &parsed.cat_nonce, aad, parsed.cat_sealed)?;
    let catalogue = catalogue::decode(pad::unpad(plain.expose())?, &mut Budget::new())?;
    Ok(OpenedHead {
        header: parsed.header,
        wraps: parsed.wraps,
        vk,
        keys,
        catalogue,
    })
}

/// Ouvre `head` avec la clé de session (et la phrase d'un coffre renforcé).
///
/// # Errors
/// [`FormatError::Passphrase`] si la phrase manque ou n'a pas lieu d'être ;
/// [`FormatError::Authentication`] pour une mauvaise clé ou phrase ; toute
/// règle du format violée.
pub fn open(
    head: &[u8],
    vsk: &Key32,
    passphrase: Option<&[u8]>,
) -> Result<OpenedHead, FormatError> {
    let parsed = parse(head)?;
    let header = &parsed.header;
    let vwk = match (&header.reinforced, passphrase) {
        (None, None) => keys::vwk(vsk, &header.vault_uuid, header.flags(), None)?,
        (Some(r), Some(phrase)) => {
            let out = argon::argon2id(&r.params, phrase, &r.salt)?;
            keys::vwk(vsk, &header.vault_uuid, header.flags(), Some(&out))?
        }
        _ => return Err(FormatError::Passphrase),
    };
    let vk = unwrap(
        &vwk,
        &parsed.wraps.vk_nonce,
        &header.wrap_aad(VK_LABEL),
        &parsed.wraps.vk_sealed,
    )?;
    finish(head, parsed, vk)
}

/// Ouvre un coffre renforcé par sa clé de récupération (et la session).
///
/// # Errors
/// [`FormatError::NoRecovery`] si le coffre n'a pas de récupération ;
/// [`FormatError::Authentication`] pour une mauvaise clé.
pub fn open_recovery(head: &[u8], vsk: &Key32, rk: &Key32) -> Result<OpenedHead, FormatError> {
    let parsed = parse(head)?;
    let Some((nonce, sealed)) = parsed.wraps.recovery else {
        return Err(FormatError::NoRecovery);
    };
    let rwk = keys::rwk(vsk, &parsed.header.vault_uuid, rk)?;
    let vk = unwrap(
        &rwk,
        &nonce,
        &parsed.header.wrap_aad(RECOVERY_LABEL),
        &sealed,
    )?;
    finish(head, parsed, vk)
}
