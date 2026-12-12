//! `verrou_efface_les_cles` (plan O.2, tâche 8) : verrouiller ne laisse
//! aucune clé du coffre dans un bloc libéré. Hors Miri : le test lit des
//! blocs libérés, ce que seule la machine réelle montre. Toutes les clés
//! sont des **vecteurs de test**.
//!
//! Ce que ce test ne voit pas : la pile. Une clé déplacée y laisse une
//! copie que rien n'efface ici.

// Allocateur de test : `unsafe` limité à ce fichier, jamais dans la
// bibliothèque (`forbid(unsafe_code)`).
#![allow(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]
#![cfg(not(miri))]

mod commun;

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicUsize, Ordering};

use commun::{T0, TestRng, fresh, login, vsk};
use obsidienne_core::clock::Instant;
use obsidienne_core::session::Vault;
use obsidienne_core::store::{FileName, Store};
use obsidienne_format::head;

/// Clé du coffre, clé du catalogue, clé d'enveloppe : ce qu'aucun bloc
/// libéré ne doit contenir.
static KEYS: OnceLock<[[u8; 32]; 3]> = OnceLock::new();

struct Watch;

// Seul le fil qui mesure regarde.
thread_local! {
    static WATCHING: Cell<bool> = const { Cell::new(false) };
}
static DIRTY: AtomicUsize = AtomicUsize::new(0);

unsafe impl GlobalAlloc for Watch {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if WATCHING.with(Cell::get)
            && let Some(keys) = KEYS.get()
        {
            // SAFETY : le bloc est encore à nous jusqu'au `dealloc` système.
            let block = unsafe { std::slice::from_raw_parts(ptr, layout.size()) };
            if block.windows(32).any(|w| keys.iter().any(|k| w == k)) {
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
fn verrou_efface_les_cles() {
    let mut open = fresh(1);
    open.upsert(login("Courriel", b"mot de test"), 1, &mut TestRng(90))
        .unwrap();

    // Les clés de ce coffre, retrouvées par le format.
    let bytes = open.store().read(&FileName::Head, 1 << 20).unwrap();
    let opened = head::open(&bytes, &vsk(0), None).unwrap();
    let keys = [
        *opened.vk.expose(),
        *opened.keys.catalogue.expose(),
        *opened.keys.wrap.expose(),
    ];
    assert!(keys[0] != keys[1] && keys[1] != keys[2] && keys[0] != keys[2]);
    KEYS.set(keys).unwrap();
    drop(opened);

    // L'allocateur voit bien une clé libérée sans effacement.
    let (dirty, ()) = dirty_frees(|| drop(Box::new(keys[2])));
    assert_eq!(dirty, 1);

    // Verrouiller : aucun bloc sale.
    let mut vault = Vault::adopt(open, T0);
    let (dirty, ()) = dirty_frees(|| vault.lock());
    assert_eq!(dirty, 0);
    assert!(!vault.is_open());

    // Ouvrir, écrire, puis verrouillage par inactivité.
    let (dirty, ()) = dirty_frees(|| {
        vault.unlock(vsk(0), None, T0).unwrap();
        let open = vault.open(T0).unwrap();
        open.upsert(login("Banque", b"autre mot de test"), 2, &mut TestRng(91))
            .unwrap();
        vault.tick(Instant::from_millis(301_000));
    });
    assert_eq!(dirty, 0);
    assert!(!vault.is_open());

    // Une mauvaise clé, puis un coffre ouvert qu'on lâche sans le verrouiller.
    let (dirty, ()) = dirty_frees(|| {
        vault.unlock(vsk(1), None, T0).unwrap_err();
        vault.unlock(vsk(0), None, T0).unwrap();
        drop(vault);
    });
    assert_eq!(dirty, 0);
}
