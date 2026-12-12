//! Refus du format : une variante par règle (format.md).

use crate::crypto::CryptoError;
use core::fmt;

/// Refus d'un fichier ou d'une valeur du coffre.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FormatError {
    /// Magique inattendue.
    BadMagic,
    /// Version du format inconnue.
    UnsupportedVersion,
    /// Drapeau inconnu.
    UnknownFlags,
    /// `RECOVERY` sans `REINFORCED`, ou enveloppes qui ne suivent pas les drapeaux.
    FlagConflict,
    /// Champ réservé non nul, ou valeur nulle interdite.
    Reserved,
    /// Génération nulle.
    BadGeneration,
    /// Paramètres d'Argon2id hors bornes, ou présents sans `REINFORCED`.
    KdfParams,
    /// Longueur de chiffré impossible.
    BadLength,
    /// Fin de données avant la fin d'un champ.
    Truncated,
    /// Octets après la fin attendue.
    TrailingBytes,
    /// Étiquette AEAD fausse.
    Authentication,
    /// Remplissage non canonique.
    BadPadding,
    /// Section inconnue.
    UnknownSection,
    /// Ordre strict violé (doublon ou désordre).
    Order,
    /// Section obligatoire absente.
    Missing,
    /// Section présente mais vide (le vide s'écrit par l'absence).
    Empty,
    /// Texte invalide.
    BadText,
    /// Identifiant d'application ou lien invalide.
    BadLink,
    /// Origine web non canonique.
    BadOrigin,
    /// Version d'entrée nulle.
    BadVersion,
    /// Genre d'entrée inconnu.
    UnknownKind,
    /// Date de modification antérieure à la création.
    BadTime,
    /// Réglages hors bornes.
    BadSettings,
    /// Trop d'éléments.
    TooMany,
    /// Valeur trop longue.
    TooLong,
    /// Empreinte du fichier d'entrée différente de celle du catalogue.
    DigestMismatch,
    /// Fichier d'un autre coffre.
    WrongVault,
    /// Fichier d'une autre entrée ou d'une autre version.
    WrongEntry,
    /// Section TOTP invalide.
    BadTotp,
    /// Champ personnel invalide.
    BadField,
    /// Corps incohérent avec le genre de l'entrée.
    KindMismatch,
    /// Compteur de travail épuisé.
    Budget,
    /// Génération inférieure à celle rangée.
    Rollback,
    /// Même génération, autre contenu.
    Forked,
    /// Génération > 1 sans état rangé.
    CounterMissing,
    /// Phrase exigée et absente, ou donnée pour un coffre ordinaire.
    Passphrase,
    /// Ouverture par récupération d'un coffre qui n'en a pas.
    NoRecovery,
    /// Autre refus de la cryptographie (aléa, Argon2id).
    Crypto(CryptoError),
}

impl From<CryptoError> for FormatError {
    fn from(e: CryptoError) -> Self {
        match e {
            CryptoError::Authentication => Self::Authentication,
            CryptoError::KdfParams | CryptoError::KdfPolicy => Self::KdfParams,
            other => Self::Crypto(other),
        }
    }
}

impl fmt::Display for FormatError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self, f)
    }
}

impl core::error::Error for FormatError {}
