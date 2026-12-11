//! Anti-retour arrière (format §7) : `(génération, SHA-256 de head)` rangé
//! hors du fichier, chez `accountd` (exigence X2).

use obsidienne_crypto::digest::{ct_eq, sha256};

use crate::{FormatError, head};

/// État rangé : 48 octets, `LE64(génération) ‖ empreinte ‖ réservé nul`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RollbackRecord {
    generation: u64,
    digest: [u8; 32],
}

impl RollbackRecord {
    /// Génération rangée.
    #[must_use]
    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// Les 48 octets à ranger.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; 48] {
        let mut out = [0u8; 48];
        let (gen_bytes, rest) = out.split_at_mut(8);
        gen_bytes.copy_from_slice(&self.generation.to_le_bytes());
        if let Some(d) = rest.get_mut(..32) {
            d.copy_from_slice(&self.digest);
        }
        out
    }

    /// Relit 48 octets rangés.
    ///
    /// # Errors
    /// [`FormatError::Reserved`] si les 8 derniers octets ne sont pas nuls.
    pub fn from_bytes(bytes: &[u8; 48]) -> Result<Self, FormatError> {
        let (gen_bytes, rest) = bytes.split_at(8);
        let (digest, reserved) = rest.split_at(32);
        if reserved.iter().any(|b| *b != 0) {
            return Err(FormatError::Reserved);
        }
        let mut g = [0u8; 8];
        g.copy_from_slice(gen_bytes);
        let mut d = [0u8; 32];
        d.copy_from_slice(digest);
        Ok(Self {
            generation: u64::from_le_bytes(g),
            digest: d,
        })
    }
}

/// Compare `head` à l'état rangé ; rend l'état à ranger s'il est accepté.
///
/// # Errors
/// [`FormatError::Rollback`], [`FormatError::Forked`],
/// [`FormatError::CounterMissing`], ou un refus de l'en-tête.
pub fn check_rollback(
    stored: Option<&RollbackRecord>,
    head_bytes: &[u8],
) -> Result<RollbackRecord, FormatError> {
    let header = head::read_header(head_bytes)?;
    let current = RollbackRecord {
        generation: header.generation,
        digest: sha256(head_bytes),
    };
    match stored {
        None if current.generation == 1 => Ok(current),
        None => Err(FormatError::CounterMissing),
        Some(s) if current.generation < s.generation => Err(FormatError::Rollback),
        Some(s) if current.generation == s.generation && !ct_eq(&current.digest, &s.digest) => {
            Err(FormatError::Forked)
        }
        Some(_) => Ok(current),
    }
}
