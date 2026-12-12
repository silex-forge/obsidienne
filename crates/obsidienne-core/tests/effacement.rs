//! Effacement à la remise (plan O.2, tâche 6) : le corps déchiffré d'une
//! entrée ne survit pas à l'appel. Hors Miri : le test lit des blocs
//! libérés, ce que seule la machine réelle montre. Tous les secrets sont
//! des **valeurs de test**.

// Allocateur de test : `unsafe` limité à ce fichier, jamais dans la
// bibliothèque (`forbid(unsafe_code)`).
#![allow(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]
#![cfg(not(miri))]

mod commun;

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::sync::atomic::{AtomicUsize, Ordering};

use commun::{T0, TestRng, fresh, login};
use obsidienne_core::binding::{AppId, Requester};
use obsidienne_core::fill::FieldSet;
use obsidienne_core::ticket::Action;
use obsidienne_format::crypto::SecretBytes;
use obsidienne_format::{Link, Text};

/// Motifs reconnaissables, qu'aucun autre bloc ne contient.
const PASSWORD: &[u8; 32] = b"MOT-DE-TEST-A-EFFACER-0123456789";
const NOTES: &[u8; 32] = b"NOTE-DE-TEST-A-EFFACER-012345678";

/// Allocateur qui, pendant une mesure, compte les blocs libérés contenant
/// encore un motif.
struct Watch;

// Seul le fil qui mesure regarde : les autres tests tournent en parallèle.
thread_local! {
    static WATCHING: Cell<bool> = const { Cell::new(false) };
}
static DIRTY: AtomicUsize = AtomicUsize::new(0);

unsafe impl GlobalAlloc for Watch {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if WATCHING.with(Cell::get) {
            // SAFETY : le bloc est encore à nous jusqu'au `dealloc` système.
            let block = unsafe { std::slice::from_raw_parts(ptr, layout.size()) };
            if block.windows(32).any(|w| w == PASSWORD || w == NOTES) {
                DIRTY.fetch_add(1, Ordering::SeqCst);
            }
        }
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: Watch = Watch;

fn dirty_frees<R>(work: impl FnOnce() -> R) -> (usize, R) {
    DIRTY.store(0, Ordering::SeqCst);
    WATCHING.with(|w| w.set(true));
    let result = work();
    WATCHING.with(|w| w.set(false));
    (DIRTY.load(Ordering::SeqCst), result)
}

/// Un seul test dans ce fichier : le compteur est global.
#[test]
fn le_corps_dechiffre_est_efface_avant_le_retour() {
    // L'allocateur voit bien un secret libéré sans effacement.
    let (dirty, ()) = dirty_frees(|| drop(PASSWORD.to_vec()));
    assert_eq!(dirty, 1);

    let mut open = fresh(1);
    let mut rng = TestRng(60);
    let mut draft = login("Courriel", PASSWORD);
    draft.body.notes = Some(SecretBytes::copy_of(NOTES));
    draft.meta.links = vec![Link::App(Text::new("org.example.courriel").unwrap())];
    let id = open.upsert(draft, 1, &mut rng).unwrap();
    let who = Requester::App(AppId::new("org.example.courriel").unwrap());

    // Remise du mot de passe : les notes, déchiffrées avec lui, ne sortent
    // pas et sont effacées ; le mot de passe remis l'est à sa libération.
    let fields = FieldSet {
        username: false,
        password: true,
    };
    let ticket = open.tickets_mut().issue_consent(who.clone(), id, T0);
    let (dirty, bundle) = dirty_frees(|| open.release(ticket, id, fields, T0).unwrap());
    assert_eq!(dirty, 0);
    assert_eq!(bundle.password.as_ref().unwrap().expose(), PASSWORD);
    let (dirty, ()) = dirty_frees(|| drop(bundle));
    assert_eq!(dirty, 0);

    // Remise de l'identifiant seul : rien du corps ne sort ni ne reste.
    let fields = FieldSet {
        username: true,
        password: false,
    };
    let ticket = open.tickets_mut().issue_consent(who, id, T0);
    let (dirty, bundle) = dirty_frees(|| open.release(ticket, id, fields, T0).unwrap());
    assert_eq!(dirty, 0);
    assert!(bundle.password.is_none());

    // Révélation, puis libération du corps révélé.
    let ticket = open.tickets_mut().issue(Action::Reveal(id), T0);
    let (dirty, body) = dirty_frees(|| open.reveal(ticket, id, T0).unwrap());
    assert_eq!(dirty, 0);
    assert_eq!(body.notes.as_ref().unwrap().expose(), NOTES);
    let (dirty, ()) = dirty_frees(|| drop(body));
    assert_eq!(dirty, 0);

    // Écriture d'une entrée, verrouillage : aucun bloc sale non plus.
    let (dirty, locked) = dirty_frees(|| {
        let mut draft = login("Autre", PASSWORD);
        draft.body.notes = Some(SecretBytes::copy_of(NOTES));
        open.upsert(draft, 2, &mut rng).unwrap();
        open.lock()
    });
    assert_eq!(dirty, 0);
    drop(locked);
}
