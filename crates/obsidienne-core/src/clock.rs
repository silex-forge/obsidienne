//! Temps du moteur : un instant monotone, donné par l'appelant à chaque
//! opération qui en dépend (durée de vie des tickets). Le moteur ne lit
//! aucune horloge lui-même : il reste déterministe.

/// Instant d'une horloge monotone, en millisecondes depuis une origine
/// quelconque (le démarrage, sur Silex).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Instant(u64);

impl Instant {
    /// Instant à `millis` millisecondes de l'origine.
    #[must_use]
    pub const fn from_millis(millis: u64) -> Self {
        Self(millis)
    }

    /// Millisecondes écoulées depuis `earlier` ; zéro si `earlier` est
    /// postérieur (une horloge monotone ne recule pas).
    #[must_use]
    pub const fn since(self, earlier: Self) -> u64 {
        self.0.saturating_sub(earlier.0)
    }
}
