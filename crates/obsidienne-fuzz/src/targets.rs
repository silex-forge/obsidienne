//! Cibles du fuzzing. Chacune fabrique une valeur valide, la mute, puis
//! vérifie une propriété forte :
//! - un fichier authentifié muté n'est accepté que s'il est resté identique ;
//! - un décodage accepté se réencode octet pour octet (encodage unique) ;
//! - les prédicats de texte et de lien égalent leur référence ;
//! - aucun cas ne panique, aucun Argon2id ne tourne sur des paramètres lus.

use obsidienne_format::crypto::KdfParams;
use obsidienne_format::limits::KDF_POLICY;
use obsidienne_format::{Budget, FormatError, catalogue, check_rollback, entry, head, pad, text};

use crate::generate;
use crate::mutate::mutate;
use crate::reference;
use crate::rng::Rng;

/// Issue d'un cas.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Verdict {
    /// Accepté (et la propriété tient).
    Accepted,
    /// Refusé, avec la variante du refus.
    Refused(String),
}

/// Une cible : un cas par graine ; `Err` décrit une propriété violée.
pub type Target = fn(&mut Rng) -> Result<Verdict, String>;

/// Cibles connues.
pub const TARGETS: &[(&str, Target)] = &[
    ("head_header", head_header),
    ("head_open", head_open),
    ("catalogue_decode", catalogue_decode),
    ("entry_open", entry_open),
    ("text", text_target),
    ("origin", origin_target),
];

fn verdict<T>(result: &Result<T, FormatError>) -> Verdict {
    match result {
        Ok(_) => Verdict::Accepted,
        Err(e) => Verdict::Refused(format!("{e:?}")),
    }
}

/// Un coffre ordinaire valide et sa clé de session.
fn ordinary(rng: &mut Rng) -> Result<(obsidienne_format::crypto::Key32, Vec<u8>), String> {
    let vsk = generate::key(rng);
    let created = head::create(&vsk, None, rng).map_err(|e| format!("create : {e:?}"))?;
    let keys = obsidienne_format::keys::derive(&created.vk, &created.header.vault_uuid)
        .map_err(|e| format!("derive : {e:?}"))?;
    let cat = generate::catalogue(rng, 4);
    let bytes = head::seal(&created.header, &created.wraps, &keys.catalogue, &cat, rng)
        .map_err(|e| format!("seal : {e:?}"))?;
    Ok((vsk, bytes))
}

/// Valeurs de bord des paramètres d'Argon2id.
const KDF_EDGES: &[u32] = &[
    0,
    1,
    2,
    3,
    4,
    15,
    16,
    17,
    63,
    64,
    65,
    65_535,
    65_536,
    262_144,
    1_048_576,
    1_048_577,
    u32::MAX,
];

fn put_u32(bytes: &mut [u8], at: usize, v: u32) {
    if let Some(dst) = bytes.get_mut(at..at.saturating_add(4)) {
        dst.copy_from_slice(&v.to_le_bytes());
    }
}

/// Fait passer l'en-tête pour renforcé, avec des paramètres de bord.
fn reinforce_header(rng: &mut Rng, bytes: &mut [u8]) {
    let flags = rng.pick(&[1u8, 3], 1);
    if let Some(b) = bytes.get_mut(10) {
        *b = flags;
    }
    for at in [40, 44, 48] {
        put_u32(bytes, at, rng.pick(KDF_EDGES, 0));
    }
    if let Some(salt) = bytes.get_mut(64..80)
        && !rng.one_in(4)
    {
        rng.fill(salt);
    }
}

fn head_header(rng: &mut Rng) -> Result<Verdict, String> {
    let (_, mut bytes) = ordinary(rng)?;
    if rng.one_in(3) {
        reinforce_header(rng, &mut bytes);
    }
    mutate(rng, &mut bytes);
    let result = head::read_header(&bytes);
    if let Ok(h) = &result {
        let generation = bytes
            .get(32..40)
            .and_then(|g| <[u8; 8]>::try_from(g).ok())
            .map(u64::from_le_bytes);
        if generation != Some(h.generation) || h.generation == 0 {
            return Err("génération lue différente des octets".into());
        }
        if let Some(r) = &h.reinforced
            && (r.params.m_kib() > KDF_POLICY.max_m_kib()
                || r.params.t() > KDF_POLICY.max_t()
                || r.params.p() > KDF_POLICY.max_p()
                || KdfParams::new(r.params.m_kib(), r.params.t(), r.params.p()).is_err()
                || r.salt == [0; 16])
        {
            return Err("paramètres hors bornes acceptés".into());
        }
    }
    // L'anti-retour lit le même en-tête : il ne doit pas paniquer non plus.
    let _ = check_rollback(None, &bytes);
    Ok(verdict(&result))
}

fn head_open(rng: &mut Rng) -> Result<Verdict, String> {
    let (vsk, original) = ordinary(rng)?;
    let mut bytes = original.clone();
    if rng.one_in(8) {
        reinforce_header(rng, &mut bytes);
    }
    mutate(rng, &mut bytes);
    // Jamais d'Argon2id sur des paramètres lus : un en-tête qui se dit
    // renforcé est ouvert sans phrase, et doit être refusé.
    let result = head::open(&bytes, &vsk, None);
    match (&result, bytes == original) {
        (Ok(_), false) => Err("coffre muté accepté".into()),
        (Err(e), true) => Err(format!("coffre intact refusé : {e:?}")),
        _ => Ok(verdict(&result)),
    }
}

fn catalogue_decode(rng: &mut Rng) -> Result<Verdict, String> {
    let cat = generate::catalogue(rng, 6);
    let encoded = catalogue::encode(&cat).map_err(|e| format!("encode : {e:?}"))?;
    let mut bytes = encoded.expose().to_vec();
    if rng.one_in(4) {
        // Remplissage : un clair accepté est le remplissage de son corps.
        let padded = pad::pad(&bytes, 1 << 22).map_err(|e| format!("pad : {e:?}"))?;
        let mut padded = padded.expose().to_vec();
        mutate(rng, &mut padded);
        return match pad::unpad(&padded) {
            Ok(body) => {
                let again = pad::pad(body, 1 << 22).map_err(|e| format!("repad : {e:?}"))?;
                if again.expose() == padded.as_slice() {
                    Ok(Verdict::Accepted)
                } else {
                    Err("remplissage accepté sous deux formes".into())
                }
            }
            Err(e) => Ok(Verdict::Refused(format!("{e:?}"))),
        };
    }
    mutate(rng, &mut bytes);
    let result = catalogue::decode(&bytes, &mut Budget::new());
    if let Ok(decoded) = &result {
        let again = catalogue::encode(decoded).map_err(|e| format!("réencodage : {e:?}"))?;
        if again.expose() != bytes.as_slice() {
            return Err("catalogue accepté sous un second encodage".into());
        }
    }
    Ok(verdict(&result))
}

fn entry_open(rng: &mut Rng) -> Result<Verdict, String> {
    let mut uuid = [0u8; 16];
    rng.fill(&mut uuid);
    if let Some(b) = uuid.first_mut() {
        *b |= 1;
    }
    let wrap = generate::key(rng);
    let mut record = generate::record(rng);
    let body = generate::body(rng, record.kind);
    if rng.one_in(3) {
        // Corps : un décodage accepté se réencode à l'identique.
        let encoded = entry::encode_body(&body).map_err(|e| format!("encode : {e:?}"))?;
        let mut bytes = encoded.expose().to_vec();
        mutate(rng, &mut bytes);
        let result = entry::decode_body(&bytes, &mut Budget::new());
        if let Ok(decoded) = &result {
            let again = entry::encode_body(decoded).map_err(|e| format!("réencodage : {e:?}"))?;
            if again.expose() != bytes.as_slice() {
                return Err("corps accepté sous un second encodage".into());
            }
        }
        return Ok(verdict(&result));
    }
    let ek = generate::key(rng);
    let file = entry::seal_entry(&uuid, &record.id, record.version, &ek, &body, rng)
        .map_err(|e| format!("seal : {e:?}"))?;
    let (n, s) = entry::wrap_entry_key(&wrap, &uuid, &record.id, record.version, &ek, rng)
        .map_err(|e| format!("wrap : {e:?}"))?;
    record.ek_nonce = n;
    record.ek_sealed = s;
    let mut mutated = file.clone();
    mutate(rng, &mut mutated);
    // La moitié du temps, l'empreinte suit la mutation : c'est alors l'AEAD
    // et les liaisons qui doivent refuser.
    record.digest =
        obsidienne_format::crypto::digest::sha256(if rng.one_in(2) { &mutated } else { &file });
    let result = entry::open_entry(&mutated, &uuid, &record, &wrap, &mut Budget::new());
    match (&result, mutated == file) {
        (Ok(_), false) => Err("entrée mutée acceptée".into()),
        (Err(FormatError::DigestMismatch), true) => Ok(Verdict::Refused("DigestMismatch".into())),
        (Err(e), true) => Err(format!("entrée intacte refusée : {e:?}")),
        _ => Ok(verdict(&result)),
    }
}

fn text_target(rng: &mut Rng) -> Result<Verdict, String> {
    let mut bytes = generate::text(rng, 64).as_bytes().to_vec();
    mutate(rng, &mut bytes);
    let max = rng.pick(&[1usize, 16, 64, 256], 64);
    let newlines = rng.one_in(2);
    let ours = text::check_text(&bytes, max, newlines);
    if ours.is_ok() != reference::text_ok(&bytes, max, newlines) {
        return Err(format!(
            "texte {bytes:?} : format {ours:?}, référence en désaccord"
        ));
    }
    Ok(verdict(&ours))
}

fn origin_target(rng: &mut Rng) -> Result<Verdict, String> {
    let app = rng.one_in(2);
    let mut bytes = if app {
        generate::app_id(rng).into_bytes()
    } else {
        generate::origin(rng).into_bytes()
    };
    if !rng.one_in(4) {
        mutate(rng, &mut bytes);
    }
    let (ours, theirs) = if app {
        (text::check_app_id(&bytes), reference::app_id_ok(&bytes))
    } else {
        (text::check_origin(&bytes), reference::origin_ok(&bytes))
    };
    if ours.is_ok() != theirs {
        let s = String::from_utf8_lossy(&bytes);
        return Err(format!(
            "lien « {s} » : format {ours:?}, référence {theirs}"
        ));
    }
    Ok(verdict(&ours))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Quelques cas de chaque cible à chaque `cargo test` ; les campagnes
    /// longues passent par le binaire.
    #[test]
    fn every_target_holds_on_a_few_seeds() {
        for (name, target) in TARGETS {
            for seed in 0..40u64 {
                if let Err(e) = target(&mut Rng::new(seed)) {
                    panic!("{name}, graine {seed} : {e}");
                }
            }
        }
    }

    /// Les valeurs générées sont valides : sans mutation, tout est accepté.
    #[test]
    fn generated_values_are_valid() {
        let mut rng = Rng::new(99);
        for _ in 0..200 {
            assert!(text::check_app_id(generate::app_id(&mut rng).as_bytes()).is_ok());
            assert!(text::check_origin(generate::origin(&mut rng).as_bytes()).is_ok());
            let cat = generate::catalogue(&mut rng, 3);
            assert!(catalogue::encode(&cat).is_ok());
            let kind = if rng.one_in(2) {
                obsidienne_format::Kind::Note
            } else {
                obsidienne_format::Kind::Login
            };
            let body = generate::body(&mut rng, kind);
            assert!(entry::encode_body(&body).is_ok());
            assert!(entry::check_kind(kind, &body).is_ok());
        }
    }
}
