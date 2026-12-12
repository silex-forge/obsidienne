//! Plafonds du format (§2.3), chacun testé à la borne et à la borne + 1.

/// Entrées d'un coffre.
pub const MAX_ENTRIES: usize = 4096;
/// Clair du catalogue, remplissage compris.
pub const MAX_CATALOGUE_PLAIN: usize = 4 * 1024 * 1024;
/// Clair du corps d'une entrée, remplissage compris.
pub const MAX_ENTRY_PLAIN: usize = 64 * 1024;
/// Fichier `head` entier : en-tête et enveloppes (252 octets), catalogue
/// scellé (clair et étiquette de 16 octets). Borne de sa lecture.
pub const MAX_HEAD_FILE: usize = 252 + MAX_CATALOGUE_PLAIN + 16;
/// Fichier d'entrée entier : en-tête (84 octets), corps scellé. Borne de sa
/// lecture.
pub const MAX_ENTRY_FILE: usize = 84 + MAX_ENTRY_PLAIN + 16;
/// Titre, en octets.
pub const MAX_TITLE: usize = 256;
/// Identifiant, en octets.
pub const MAX_USERNAME: usize = 256;
/// Liens d'une entrée.
pub const MAX_LINKS: usize = 32;
/// Origine web, en octets.
pub const MAX_ORIGIN: usize = 253;
/// Identifiant d'application, en octets (grammaire de Géode).
pub const MAX_APP_ID: usize = 64;
/// Étiquettes d'une entrée.
pub const MAX_TAGS: usize = 16;
/// Étiquette, en octets.
pub const MAX_TAG: usize = 64;
/// Mot de passe, en octets.
pub const MAX_PASSWORD: usize = 1024;
/// Notes, en octets.
pub const MAX_NOTES: usize = 32 * 1024;
/// Champs personnels d'une entrée.
pub const MAX_FIELDS: usize = 32;
/// Nom d'un champ, en octets.
pub const MAX_FIELD_NAME: usize = 64;
/// Valeur d'un champ, en octets.
pub const MAX_FIELD_VALUE: usize = 1024;
/// Graine TOTP, en octets.
pub const MAX_TOTP_SECRET: usize = 64;
/// Argon2id d'un coffre renforcé neuf : 128 Mio, 3 passes, 4 voies.
/// **Provisoire** : valeurs proposées par Onyx pour une connexion (0,77 s au
/// minimum mesuré sur une machine chargée), pas encore figées. En lecture
/// comme en écriture, les bornes sont celles d'Onyx (`KdfParams::new`) : de
/// 64 à 256 Mio, 3 ou 4 passes, 1 à 4 voies ; un en-tête au-delà est refusé
/// avant tout calcul et toute allocation.
pub const KDF_DEFAULT: (u32, u32, u32) = (131_072, 3, 4);
/// Granule du remplissage.
pub const PAD: usize = 256;
/// Unités du compteur de travail d'un décodage.
pub const DECODE_BUDGET: u32 = 1 << 20;
/// Délai d'inactivité minimal, en secondes.
pub const INACTIVITY_MIN: u32 = 60;
/// Délai d'inactivité maximal, en secondes.
pub const INACTIVITY_MAX: u32 = 86_400;
