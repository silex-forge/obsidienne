//! Écriture petit-boutiste ; les longueurs qui ne tiennent pas dans leur
//! champ sont refusées (`TooLong`).

use alloc::vec::Vec;

use crate::FormatError;

pub(crate) fn u8_len(n: usize) -> Result<u8, FormatError> {
    u8::try_from(n).map_err(|_| FormatError::TooLong)
}

pub(crate) fn u16_len(n: usize) -> Result<u16, FormatError> {
    u16::try_from(n).map_err(|_| FormatError::TooLong)
}

pub(crate) fn u32_len(n: usize) -> Result<u32, FormatError> {
    u32::try_from(n).map_err(|_| FormatError::TooLong)
}

pub(crate) fn put_u16(out: &mut Vec<u8>, v: u16) {
    out.extend_from_slice(&v.to_le_bytes());
}

pub(crate) fn put_u32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_le_bytes());
}

pub(crate) fn put_u64(out: &mut Vec<u8>, v: u64) {
    out.extend_from_slice(&v.to_le_bytes());
}
