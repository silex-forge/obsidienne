//! Hiérarchie de clés du coffre (conception D9, format §3), sur les
//! dérivations à domaine séparé d'Onyx, chaque morceau d'IKM et de contexte
//! encadré par sa longueur (`HKDF_O` du format, §3).

use crate::crypto::{CryptoError, Domain, Key32, hkdf_sha512};

/// Domaine de VWK.
pub const VWK: Domain = Domain::new(b"obsidienne.vwk.v1");
/// Domaine de RWK (clé de récupération du coffre renforcé, format §5.1.1).
pub const RECOVERY: Domain = Domain::new(b"obsidienne.recovery.v1");
/// Domaine de la clé du catalogue.
pub const CATALOGUE: Domain = Domain::new(b"obsidienne.catalogue.v1");
/// Domaine de la clé d'enveloppe des clés d'entrée.
pub const ENTRY_KEY: Domain = Domain::new(b"obsidienne.entry-key.v1");
/// Domaine de la clé d'export.
pub const EXPORT: Domain = Domain::new(b"obsidienne.export.v1");

/// `VWK = HKDF_O(vault_uuid, [VSK, R], VWK, [LE16(drapeaux)])`, R étant la
/// sortie d'Argon2id de la phrase (coffre renforcé) ; sans R, IKM = `[VSK]`.
///
/// # Errors
/// Celles de [`hkdf_sha512`].
pub fn vwk(
    vsk: &Key32,
    vault_uuid: &[u8; 16],
    flags: u16,
    reinforced: Option<&Key32>,
) -> Result<Key32, CryptoError> {
    let flags = flags.to_le_bytes();
    match reinforced {
        Some(r) => hkdf_sha512(&VWK, vault_uuid, &[vsk.expose(), r.expose()], &[&flags]),
        None => hkdf_sha512(&VWK, vault_uuid, &[vsk.expose()], &[&flags]),
    }
}

/// `RWK = HKDF_O(vault_uuid, [VSK, RK], RECOVERY, [])`.
///
/// # Errors
/// Celles de [`hkdf_sha512`].
pub fn rwk(vsk: &Key32, vault_uuid: &[u8; 16], rk: &Key32) -> Result<Key32, CryptoError> {
    hkdf_sha512(&RECOVERY, vault_uuid, &[vsk.expose(), rk.expose()], &[])
}

/// Clé d'export : `HKDF_O(export_uuid, [sortie d'Argon2id], EXPORT, [])`.
///
/// # Errors
/// Celles de [`hkdf_sha512`].
pub fn export_key(argon_out: &Key32, export_uuid: &[u8; 16]) -> Result<Key32, CryptoError> {
    hkdf_sha512(&EXPORT, export_uuid, &[argon_out.expose()], &[])
}

/// Clés tirées de VK.
#[derive(Debug)]
pub struct VaultKeys {
    /// K_cat : chiffre le catalogue.
    pub catalogue: Key32,
    /// K_wrap : enveloppe les clés d'entrée.
    pub wrap: Key32,
}

/// K_cat et K_wrap (format §3.3) : deux dérivations de VK sous deux
/// domaines.
///
/// # Errors
/// Celles de [`hkdf_sha512`].
pub fn derive(vk: &Key32, vault_uuid: &[u8; 16]) -> Result<VaultKeys, CryptoError> {
    Ok(VaultKeys {
        catalogue: hkdf_sha512(&CATALOGUE, vault_uuid, &[vk.expose()], &[])?,
        wrap: hkdf_sha512(&ENTRY_KEY, vault_uuid, &[vk.expose()], &[])?,
    })
}
