//! Compteur de travail d'un décodage (format §2.3, `DECODE_BUDGET`).

use crate::{FormatError, limits::DECODE_BUDGET};

/// Unités de travail restantes : une par section, enregistrement, lien,
/// étiquette ou champ visité.
#[derive(Debug)]
pub struct Budget {
    left: u32,
}

impl Budget {
    /// Budget complet.
    #[must_use]
    pub fn new() -> Self {
        Self::with(DECODE_BUDGET)
    }

    /// Budget de `units` unités.
    #[must_use]
    pub fn with(units: u32) -> Self {
        Self { left: units }
    }

    /// Dépense une unité.
    ///
    /// # Errors
    /// [`FormatError::Budget`] quand il n'en reste plus.
    pub fn spend(&mut self) -> Result<(), FormatError> {
        self.left = self.left.checked_sub(1).ok_or(FormatError::Budget)?;
        Ok(())
    }
}

impl Default for Budget {
    fn default() -> Self {
        Self::new()
    }
}
