//! Compteur anti-retour (format §7, conception D15) : `accountd` le garde
//! sur Silex (exigence X2), la mémoire en test.

use core::fmt;

use obsidienne_format::RollbackRecord;

/// Le compteur est injoignable ou a refusé.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CounterError;

impl fmt::Display for CounterError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("compteur indisponible")
    }
}

impl core::error::Error for CounterError {}

/// Lieu sûr où ranger `(génération, empreinte de head)`.
pub trait Counter {
    /// Dernier enregistrement rangé, s'il y en a un.
    ///
    /// # Errors
    /// [`CounterError`] si le compteur ne répond pas.
    fn load(&self) -> Result<Option<RollbackRecord>, CounterError>;

    /// Range `record` à la place du précédent.
    ///
    /// # Errors
    /// [`CounterError`] si le compteur ne répond pas.
    fn store(&mut self, record: &RollbackRecord) -> Result<(), CounterError>;
}

/// Un compteur emprunté est un compteur.
impl<C: Counter + ?Sized> Counter for &mut C {
    fn load(&self) -> Result<Option<RollbackRecord>, CounterError> {
        (**self).load()
    }

    fn store(&mut self, record: &RollbackRecord) -> Result<(), CounterError> {
        (**self).store(record)
    }
}

/// Compteur en mémoire, qui peut tomber en panne.
#[derive(Clone, Debug, Default)]
pub struct MemCounter {
    record: Option<RollbackRecord>,
    failing: bool,
}

impl MemCounter {
    /// Compteur vide.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Fait échouer (ou non) tout appel suivant ; l'enregistrement est
    /// gardé.
    pub fn fail(&mut self, failing: bool) {
        self.failing = failing;
    }
}

impl Counter for MemCounter {
    fn load(&self) -> Result<Option<RollbackRecord>, CounterError> {
        if self.failing {
            return Err(CounterError);
        }
        Ok(self.record.clone())
    }

    fn store(&mut self, record: &RollbackRecord) -> Result<(), CounterError> {
        if self.failing {
            return Err(CounterError);
        }
        self.record = Some(record.clone());
        Ok(())
    }
}
