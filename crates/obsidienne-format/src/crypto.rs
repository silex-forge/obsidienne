//! Seul point de contact avec Onyx, la couche cryptographique de Silex.
//!
//! Tout le reste d'Obsidienne — le format, le moteur, le banc de fuzzing et
//! leurs tests — nomme les primitives par ce module et jamais par
//! `onyx_crypto` (`check.sh` le vérifie). Quand l'interface d'Onyx change,
//! l'adaptation commence ici, et ce que ce module ne réexporte pas n'est
//! pas employé.

pub use onyx_crypto::{
    CryptoError, Domain, KdfParams, KdfPolicy, Key32, RandomError, RandomSource, SecretBytes, aead,
    argon, digest, hkdf_sha512, rng,
};
