//! Clair remplissé (format §5.2) : `LE32(n) ‖ corps[n] ‖ zéros`, de longueur
//! `max(256, ⌈(4 + n) / 256⌉ × 256)` exactement.

use alloc::vec::Vec;
use obsidienne_crypto::SecretBytes;

use crate::{FormatError, limits::PAD, writer::u32_len};

/// Longueur remplissée d'un corps de `n` octets ; `None` si elle déborde.
#[must_use]
pub fn padded_len(n: usize) -> Option<usize> {
    let units = n.checked_add(4)?.div_ceil(PAD);
    Some(units.checked_mul(PAD)?.max(PAD))
}

/// Remplit `body` ; refuse au-delà de `max` octets remplissés.
///
/// # Errors
/// [`FormatError::TooLong`].
pub fn pad(body: &[u8], max: usize) -> Result<SecretBytes, FormatError> {
    let total = padded_len(body.len())
        .filter(|t| *t <= max)
        .ok_or(FormatError::TooLong)?;
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&u32_len(body.len())?.to_le_bytes());
    out.extend_from_slice(body);
    out.resize(total, 0);
    Ok(SecretBytes::new(out))
}

/// Corps d'un clair remplissé, vérifié canonique.
///
/// # Errors
/// [`FormatError::BadPadding`] pour toute longueur ou tout octet de
/// remplissage inattendus.
pub fn unpad(plain: &[u8]) -> Result<&[u8], FormatError> {
    let (len, rest) = plain.split_at_checked(4).ok_or(FormatError::BadPadding)?;
    let mut n = [0u8; 4];
    n.copy_from_slice(len);
    let n = usize::try_from(u32::from_le_bytes(n)).map_err(|_| FormatError::BadPadding)?;
    let (body, padding) = rest.split_at_checked(n).ok_or(FormatError::BadPadding)?;
    if padded_len(n) != Some(plain.len()) || padding.iter().any(|b| *b != 0) {
        return Err(FormatError::BadPadding);
    }
    Ok(body)
}
