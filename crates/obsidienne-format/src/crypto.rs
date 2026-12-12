//! Seule porte vers Onyx : aucun autre fichier d'Obsidienne ne nomme
//! `onyx_crypto` (contrôlé par `check.sh`). Changer de révision d'Onyx, c'est
//! changer ce module.
//!
//! Tirages : tout octet aléatoire du coffre (identifiants, sels, clés,
//! nonces) sort du générateur d'Onyx ([`Generator`]), ensemencé par une
//! source d'entropie ([`EntropySource`]) qu'il contrôle à chaque tirage.
//! [`RandomSource`] n'est que la forme sous laquelle le format et le moteur
//! le reçoivent (`&mut dyn RandomSource`, sans paramètre de type) ; un nonce
//! ne peut pas être fabriqué autrement que par un générateur.

pub use onyx_crypto::{
    CryptoError, Domain, EntropySource, Generator, KdfParams, Key32, RandomError, SecretBytes,
    aead, argon, digest, hkdf_sha512,
};

/// Ce dont le coffre tire ses octets aléatoires : le générateur d'Onyx.
pub trait RandomSource {
    /// Remplit `out` ; en cas de refus, `out` est remis à zéro.
    ///
    /// # Errors
    /// [`CryptoError::Random`] si la source d'entropie refuse ou échoue à
    /// ses contrôles ; [`CryptoError::Length`] pour un tirage trop long.
    fn fill(&mut self, out: &mut [u8]) -> Result<(), CryptoError>;

    /// Nonce neuf pour un scellement.
    ///
    /// # Errors
    /// Comme [`RandomSource::fill`].
    fn nonce(&mut self) -> Result<aead::Nonce, CryptoError>;

    /// Clé neuve.
    ///
    /// # Errors
    /// Comme [`RandomSource::fill`].
    fn key(&mut self) -> Result<Key32, CryptoError>;
}

impl<S: EntropySource> RandomSource for Generator<S> {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), CryptoError> {
        Generator::fill(self, out)
    }

    fn nonce(&mut self) -> Result<aead::Nonce, CryptoError> {
        aead::Nonce::random(self)
    }

    fn key(&mut self) -> Result<Key32, CryptoError> {
        Key32::random(self)
    }
}

/// Tirages d'un banc d'essai, depuis une source d'entropie nue : un
/// générateur neuf par tirage, ensemencé par `source`. Les octets rendus ne
/// sont pas ceux de la source, et ils diffèrent d'un générateur à l'autre
/// même à graine égale (Onyx numérote ses générateurs). Un service garde
/// plutôt un [`Generator`] pour toute sa durée.
pub mod once {
    use super::{CryptoError, EntropySource, Generator, Key32, aead};

    /// Remplit `out` par un générateur neuf.
    ///
    /// # Errors
    /// Comme [`super::RandomSource::fill`].
    pub fn fill<S: EntropySource>(source: &mut S, out: &mut [u8]) -> Result<(), CryptoError> {
        Generator::new(source)?.fill(out)
    }

    /// Nonce tiré d'un générateur neuf.
    ///
    /// # Errors
    /// Comme [`super::RandomSource::fill`].
    pub fn nonce<S: EntropySource>(source: &mut S) -> Result<aead::Nonce, CryptoError> {
        aead::Nonce::random(&mut Generator::new(source)?)
    }

    /// Clé tirée d'un générateur neuf.
    ///
    /// # Errors
    /// Comme [`super::RandomSource::fill`].
    pub fn key<S: EntropySource>(source: &mut S) -> Result<Key32, CryptoError> {
        Key32::random(&mut Generator::new(source)?)
    }
}
