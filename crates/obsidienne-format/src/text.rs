//! Textes, identifiants d'application et origines web (format §2.2).

use alloc::string::String;
use core::fmt;
use zeroize::Zeroize;

use crate::{FormatError, limits::MAX_APP_ID, limits::MAX_ORIGIN};

/// Texte de métadonnée (titre, identifiant, étiquette, lien), effacé à la
/// libération : les métadonnées racontent la vie de l'utilisateur (§1.1).
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Text(String);

impl Text {
    /// Texte de `s`, sans autre règle que l'UTF-8 ; les règles de chaque
    /// champ sont vérifiées à l'encodage.
    ///
    /// # Errors
    /// Aucune aujourd'hui ; gardé fallible pour les règles futures.
    pub fn new(s: &str) -> Result<Self, FormatError> {
        Ok(Self(String::from(s)))
    }

    /// Contenu.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Octets.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_bytes()
    }
}

impl Drop for Text {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl fmt::Debug for Text {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Text({} octets)", self.0.len())
    }
}

fn is_bidi_control(c: char) -> bool {
    matches!(c, '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
}

/// Vérifie un texte de 1 à `max` octets : UTF-8 valide, sans contrôle (sauf
/// `U+000A` si `newlines`), sans contrôle bidirectionnel.
///
/// # Errors
/// [`FormatError::TooLong`] au-delà de `max`, [`FormatError::BadText`]
/// sinon.
pub fn check_text(bytes: &[u8], max: usize, newlines: bool) -> Result<&str, FormatError> {
    if bytes.len() > max {
        return Err(FormatError::TooLong);
    }
    let s = core::str::from_utf8(bytes).map_err(|_| FormatError::BadText)?;
    let bad = |c: char| (c.is_control() && !(newlines && c == '\n')) || is_bidi_control(c);
    if s.is_empty() || s.chars().any(bad) {
        return Err(FormatError::BadText);
    }
    Ok(s)
}

/// Vérifie un identifiant d'application (grammaire de Géode) : `[a-z0-9.-]`,
/// 3 à 64 octets, au moins deux composants, ni début ni fin par `.` ou `-`,
/// pas de `..`.
///
/// # Errors
/// [`FormatError::BadLink`].
pub fn check_app_id(bytes: &[u8]) -> Result<(), FormatError> {
    let charset = bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'.' || *b == b'-');
    let ends = |b: Option<&u8>| matches!(b, Some(b'.' | b'-'));
    let ok = (3..=MAX_APP_ID).contains(&bytes.len())
        && charset
        && bytes.contains(&b'.')
        && !ends(bytes.first())
        && !ends(bytes.last())
        && !bytes.windows(2).any(|w| w == b"..");
    if ok {
        Ok(())
    } else {
        Err(FormatError::BadLink)
    }
}

fn check_host(host: &[u8]) -> bool {
    (1..=MAX_ORIGIN).contains(&host.len())
        && host.split(|b| *b == b'.').all(|label| {
            (1..=63).contains(&label.len())
                && label
                    .iter()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
                && label.first() != Some(&b'-')
                && label.last() != Some(&b'-')
        })
}

fn check_port(port: &[u8], default: u32) -> bool {
    let digits = (1..=5).contains(&port.len())
        && port.iter().all(u8::is_ascii_digit)
        && port.first() != Some(&b'0');
    if !digits {
        return false;
    }
    let value = port.iter().fold(0u32, |acc, d| {
        acc.saturating_mul(10)
            .saturating_add(u32::from(d.saturating_sub(b'0')))
    });
    (1..=65_535).contains(&value) && value != default
}

/// Vérifie une origine web canonique : `schéma "://" hôte [":" port]`,
/// `https` ou `http`, hôte en minuscules ASCII, port absent s'il vaut le
/// port par défaut.
///
/// # Errors
/// [`FormatError::BadOrigin`].
pub fn check_origin(bytes: &[u8]) -> Result<(), FormatError> {
    let (rest, default) = if let Some(rest) = bytes.strip_prefix(b"https://") {
        (rest, 443)
    } else if let Some(rest) = bytes.strip_prefix(b"http://") {
        (rest, 80)
    } else {
        return Err(FormatError::BadOrigin);
    };
    let ok = match rest.iter().position(|b| *b == b':') {
        Some(colon) => {
            let (host, port) = rest.split_at(colon);
            check_host(host) && check_port(port.get(1..).unwrap_or_default(), default)
        }
        None => check_host(rest),
    };
    if ok && bytes.len() <= MAX_ORIGIN {
        Ok(())
    } else {
        Err(FormatError::BadOrigin)
    }
}
