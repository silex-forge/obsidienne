//! Propriétés à graine fixe (plan O.1, tâche 10) : 10 000 catalogues et
//! corps générés s'encodent et se relisent à l'identique, et toute
//! mutation acceptée se réencode à l'identique (encodage unique).

#![allow(clippy::unwrap_used, clippy::panic)]

use obsidienne_format::{Budget, Kind, catalogue, entry};
use obsidienne_fuzz::generate;
use obsidienne_fuzz::mutate::mutate;
use obsidienne_fuzz::rng::Rng;

const CASES: u64 = 10_000;

#[test]
fn catalogue_aller_retour() {
    for seed in 0..CASES {
        let mut rng = Rng::new(seed);
        let cat = generate::catalogue(&mut rng, 5);
        let bytes = catalogue::encode(&cat).unwrap();
        let back = catalogue::decode(bytes.expose(), &mut Budget::new()).unwrap();
        assert_eq!(back.records.len(), cat.records.len(), "graine {seed}");
        assert_eq!(back.settings, cat.settings, "graine {seed}");
        for (a, b) in back.records.iter().zip(&cat.records) {
            assert_eq!(a.id, b.id);
            assert_eq!(a.meta.title, b.meta.title);
            assert_eq!(a.meta.links, b.meta.links);
        }
        assert_eq!(catalogue::encode(&back).unwrap().expose(), bytes.expose());
        let mut mutated = bytes.expose().to_vec();
        mutate(&mut rng, &mut mutated);
        if let Ok(d) = catalogue::decode(&mutated, &mut Budget::new()) {
            assert_eq!(
                catalogue::encode(&d).unwrap().expose(),
                mutated.as_slice(),
                "graine {seed}"
            );
        }
    }
}

#[test]
fn corps_aller_retour() {
    for seed in 0..CASES {
        let mut rng = Rng::new(seed);
        let kind = if rng.one_in(3) {
            Kind::Note
        } else {
            Kind::Login
        };
        let body = generate::body(&mut rng, kind);
        let bytes = entry::encode_body(&body).unwrap();
        let back = entry::decode_body(bytes.expose(), &mut Budget::new()).unwrap();
        assert_eq!(entry::encode_body(&back).unwrap().expose(), bytes.expose());
        entry::check_kind(kind, &back).unwrap();
        let mut mutated = bytes.expose().to_vec();
        mutate(&mut rng, &mut mutated);
        if let Ok(d) = entry::decode_body(&mutated, &mut Budget::new()) {
            assert_eq!(
                entry::encode_body(&d).unwrap().expose(),
                mutated.as_slice(),
                "graine {seed}"
            );
        }
    }
}
