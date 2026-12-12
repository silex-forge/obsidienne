//! Mesures du jalon O.1 sur l'hôte (en `--release`) :
//! `obsidienne-mesure argon2 <m_kib>` — durée d'Argon2id (t = 3, p = 4) ;
//! `obsidienne-mesure ouverture <n>` — ouverture d'un coffre ordinaire de
//! `n` entrées (en-tête et catalogue), puis de toutes ses entrées.
//! Chaque ligne se termine par la crête de mémoire résidente. Vecteurs de
//! test seulement.

use std::process::ExitCode;
use std::time::Instant;

use obsidienne_format::crypto::{KdfParams, Key32, SecretBytes, argon};
use obsidienne_format::{Budget, Catalogue, EntryBody, Settings, entry, head};
use obsidienne_fuzz::generate;
use obsidienne_fuzz::rng::Rng;

fn argon2(m_kib: u32) -> Result<String, String> {
    let params = KdfParams::new(m_kib, 3, 4).map_err(|e| format!("{e:?}"))?;
    let start = Instant::now();
    argon::argon2id(&params, b"vecteur de test", &[7; 16]).map_err(|e| format!("{e:?}"))?;
    Ok(format!(
        "argon2id m = {m_kib} Kio, t = 3, p = 4 : {:.0} ms",
        start.elapsed().as_secs_f64() * 1000.0
    ))
}

fn err(e: impl std::fmt::Debug) -> String {
    format!("{e:?}")
}

/// Crête de la mémoire résidente du processus (`VmHWM`, Linux).
fn peak() -> String {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            s.lines()
                .find(|l| l.starts_with("VmHWM:"))
                .map(|l| l.trim_start_matches("VmHWM:").trim().to_owned())
        })
        .unwrap_or_else(|| "inconnue".into())
}

fn opening(n: usize) -> Result<String, String> {
    let mut rng = Rng::new(42);
    let vsk = Key32::from_bytes([3; 32]);
    let created = head::create(&vsk, None, &mut rng).map_err(err)?;
    let uuid = created.header.vault_uuid;
    let keys = obsidienne_format::keys::derive(&created.vk, &uuid).map_err(err)?;
    let mut records = Vec::with_capacity(n);
    let mut files = Vec::with_capacity(n);
    for _ in 0..n {
        let mut rec = generate::record(&mut rng);
        rec.kind = obsidienne_format::Kind::Login;
        let ek = obsidienne_format::crypto::RandomSource::key(&mut rng).map_err(err)?;
        let body = EntryBody {
            password: Some(SecretBytes::copy_of(b"mot de passe de demonstration")),
            ..EntryBody::default()
        };
        let file =
            entry::seal_entry(&uuid, &rec.id, rec.version, &ek, &body, &mut rng).map_err(err)?;
        let (nonce, sealed) =
            entry::wrap_entry_key(&keys.wrap, &uuid, &rec.id, rec.version, &ek, &mut rng)
                .map_err(err)?;
        rec.digest = obsidienne_format::crypto::digest::sha256(&file);
        rec.ek_nonce = nonce;
        rec.ek_sealed = sealed;
        records.push(rec);
        files.push(file);
    }
    let mut order: Vec<usize> = (0..n).collect();
    order.sort_by_key(|i| records.get(*i).map(|r| r.id));
    let records: Vec<_> = order
        .iter()
        .filter_map(|i| records.get(*i).cloned())
        .collect();
    let files: Vec<_> = order
        .iter()
        .filter_map(|i| files.get(*i).cloned())
        .collect();
    let catalogue = Catalogue {
        settings: Settings::DEFAULT,
        records,
    };
    let bytes = head::seal(
        &created.header,
        &created.wraps,
        &keys.catalogue,
        &catalogue,
        &mut rng,
    )
    .map_err(err)?;
    let start = Instant::now();
    let opened = head::open(&bytes, &vsk, None).map_err(err)?;
    let head_ms = start.elapsed().as_secs_f64() * 1000.0;
    let start = Instant::now();
    for (file, rec) in files.iter().zip(&opened.catalogue.records) {
        entry::open_entry(file, &uuid, rec, &opened.keys.wrap, &mut Budget::new()).map_err(err)?;
    }
    let entries_ms = start.elapsed().as_secs_f64() * 1000.0;
    Ok(format!(
        "coffre de {n} entrées : head de {} octets ouvert en {head_ms:.1} ms ; {n} entrées en {entries_ms:.1} ms",
        bytes.len()
    ))
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let value = args.get(1).and_then(|v| v.parse::<u32>().ok());
    let result = match (args.first().map(String::as_str), value) {
        (Some("argon2"), Some(m)) => argon2(m),
        (Some("ouverture"), Some(n)) => opening(usize::try_from(n).unwrap_or(0)),
        _ => Err("usage : obsidienne-mesure argon2 <m_kib> | ouverture <n>".into()),
    };
    match result {
        Ok(line) => {
            println!("{line} ; crête {}", peak());
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("obsidienne-mesure : {e}");
            ExitCode::FAILURE
        }
    }
}
