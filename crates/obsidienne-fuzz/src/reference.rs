//! Prédicats de référence, écrits autrement que ceux du format (par octets
//! et par plages explicites, d'après format.md §2.2 seulement) : le fuzzing
//! compare les deux sur chaque entrée.

/// Vrai si `c` est interdit dans un texte : C0, DEL, C1, contrôles
/// bidirectionnels.
fn forbidden(c: u32, newlines: bool) -> bool {
    (c < 0x20 && !(newlines && c == 0x0a))
        || (0x7f..=0x9f).contains(&c)
        || c == 0x061c
        || c == 0x200e
        || c == 0x200f
        || (0x202a..=0x202e).contains(&c)
        || (0x2066..=0x2069).contains(&c)
}

/// Décodage UTF-8 à la main (RFC 3629 : ni surlong, ni substitut, ni
/// au-delà de U+10FFFF) ; `None` si invalide.
fn decode_utf8(bytes: &[u8]) -> Option<Vec<u32>> {
    let mut out = Vec::new();
    let mut i = 0usize;
    while let Some(&b0) = bytes.get(i) {
        let (len, min, init) = match b0 {
            0x00..=0x7f => (1usize, 0u32, u32::from(b0)),
            0xc2..=0xdf => (2, 0x80, u32::from(b0 & 0x1f)),
            0xe0..=0xef => (3, 0x800, u32::from(b0 & 0x0f)),
            0xf0..=0xf4 => (4, 0x1_0000, u32::from(b0 & 0x07)),
            _ => return None,
        };
        let mut c = init;
        for k in 1..len {
            let b = *bytes.get(i.checked_add(k)?)?;
            if b & 0xc0 != 0x80 {
                return None;
            }
            c = (c << 6) | u32::from(b & 0x3f);
        }
        if c < min || (0xd800..=0xdfff).contains(&c) || c > 0x10_ffff {
            return None;
        }
        out.push(c);
        i = i.checked_add(len)?;
    }
    Some(out)
}

/// Texte de 1 à `max` octets, valide.
#[must_use]
pub fn text_ok(bytes: &[u8], max: usize, newlines: bool) -> bool {
    !bytes.is_empty()
        && bytes.len() <= max
        && decode_utf8(bytes).is_some_and(|cs| cs.iter().all(|c| !forbidden(*c, newlines)))
}

fn ldh(label: &str) -> bool {
    let b = label.as_bytes();
    !b.is_empty()
        && b.len() <= 63
        && b.iter()
            .all(|c| matches!(c, b'a'..=b'z' | b'0'..=b'9' | b'-'))
        && !label.starts_with('-')
        && !label.ends_with('-')
}

/// Identifiant d'application (grammaire de Géode).
#[must_use]
pub fn app_id_ok(bytes: &[u8]) -> bool {
    let Ok(s) = core::str::from_utf8(bytes) else {
        return false;
    };
    let parts: Vec<&str> = s.split('.').collect();
    (3..=64).contains(&s.len())
        && parts.len() >= 2
        && parts.iter().all(|p| {
            !p.is_empty()
                && p.bytes()
                    .all(|c| matches!(c, b'a'..=b'z' | b'0'..=b'9' | b'-'))
        })
        && !s.starts_with('-')
        && !s.ends_with('-')
}

/// Origine web canonique.
#[must_use]
pub fn origin_ok(bytes: &[u8]) -> bool {
    let Ok(s) = core::str::from_utf8(bytes) else {
        return false;
    };
    let Some((scheme, rest)) = s.split_once("://") else {
        return false;
    };
    let default = match scheme {
        "https" => 443,
        "http" => 80,
        _ => return false,
    };
    let (host, port) = match rest.rsplit_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (rest, None),
    };
    let port_ok = port.is_none_or(|p| {
        !p.starts_with('0')
            && p.parse::<u32>()
                .is_ok_and(|v| (1..=65_535).contains(&v) && v != default)
            && p.bytes().all(|c| c.is_ascii_digit())
    });
    s.len() <= 253 && !host.is_empty() && host.len() <= 253 && host.split('.').all(ldh) && port_ok
}
