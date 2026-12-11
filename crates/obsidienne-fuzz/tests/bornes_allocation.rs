//! Mémoire bornée (conception V15) : des longueurs de 4 Gio annoncées dans
//! un fichier de quelques centaines d'octets sont refusées sans allouer
//! au-delà de la taille du fichier. Allocateur de test qui compte.

#![allow(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use obsidienne_format::{Budget, FormatError, catalogue, entry, head, pad};

struct Counting;

// Seul le fil qui mesure compte : les autres tests tournent en parallèle et
// allouent aussi (cause d'un échec intermittent avant 0.2.0).
thread_local! {
    static ON: Cell<bool> = const { Cell::new(false) };
}
static LARGEST: AtomicUsize = AtomicUsize::new(0);
static TOTAL: AtomicUsize = AtomicUsize::new(0);
static SERIAL: Mutex<()> = Mutex::new(());

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if ON.with(Cell::get) {
            LARGEST.fetch_max(layout.size(), Ordering::SeqCst);
            TOTAL.fetch_add(layout.size(), Ordering::SeqCst);
        }
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

/// Plus grande allocation et total alloué pendant `work`.
fn allocations(work: impl FnOnce()) -> (usize, usize) {
    let _guard = SERIAL.lock().unwrap();
    LARGEST.store(0, Ordering::SeqCst);
    TOTAL.store(0, Ordering::SeqCst);
    ON.with(|on| on.set(true));
    work();
    ON.with(|on| on.set(false));
    (LARGEST.load(Ordering::SeqCst), TOTAL.load(Ordering::SeqCst))
}

const HUGE: [u32; 3] = [u32::MAX, 1 << 31, 0x1000_0000];

fn assert_bounded(name: &str, input: &[u8], work: impl FnOnce()) {
    let (largest, total) = allocations(work);
    assert!(
        largest <= input.len().max(4096),
        "{name} : allocation de {largest} octets pour {} en entrée",
        input.len()
    );
    assert!(
        total <= 16 * input.len() + 4096,
        "{name} : {total} octets au total"
    );
}

#[test]
fn le_compteur_voit_les_allocations() {
    let (largest, total) = allocations(|| drop(std::hint::black_box(vec![0u8; 10_000])));
    assert_eq!(largest, 10_000);
    assert!(total >= 10_000);
}

/// La réservation des enregistrements suit ce que le reste du catalogue
/// peut contenir (152 octets au moins par enregistrement), pas le nombre
/// annoncé.
#[test]
fn reservation_suivant_le_reste() {
    const MIN_RECORD: usize = 152;
    for records in [1usize, 3, 10] {
        // Un octet de moins que `records` enregistrements minimaux : la
        // réservation est de `records - 1` enregistrements.
        let mut bytes = vec![0u8; 12 + records * MIN_RECORD - 1];
        bytes[..4].copy_from_slice(&300u32.to_le_bytes());
        bytes[8..12].copy_from_slice(&4096u32.to_le_bytes());
        let (largest, _) = allocations(|| {
            assert!(catalogue::decode(&bytes, &mut Budget::new()).is_err());
        });
        let bound = (records - 1) * size_of::<obsidienne_format::Record>();
        assert!(largest <= bound.max(256), "{records} : {largest} > {bound}");
    }
}

#[test]
fn catalogue_annonce_4_gio() {
    for n in HUGE.into_iter().chain([4096, 4095]) {
        let mut bytes = vec![0u8; 200];
        bytes[..4].copy_from_slice(&300u32.to_le_bytes());
        bytes[8..12].copy_from_slice(&n.to_le_bytes());
        assert_bounded("nombre d'entrées", &bytes, || {
            assert!(catalogue::decode(&bytes, &mut Budget::new()).is_err());
        });
    }
    // Un enregistrement dont les métadonnées annoncent 4 Gio.
    let mut bytes = vec![0u8; 200];
    bytes[..4].copy_from_slice(&300u32.to_le_bytes());
    bytes[8..12].copy_from_slice(&1u32.to_le_bytes());
    bytes[12] = 1;
    bytes[28] = 1;
    bytes[140] = 1;
    for len in HUGE {
        // Champs de l'enregistrement (début à 12) : longueur des métadonnées
        // à 12 + 148.
        bytes[160..164].copy_from_slice(&len.to_le_bytes());
        assert_bounded("métadonnées", &bytes, || {
            assert_eq!(
                catalogue::decode(&bytes, &mut Budget::new()).err(),
                Some(FormatError::Truncated)
            );
        });
    }
}

#[test]
fn corps_annonce_4_gio() {
    for len in HUGE {
        let mut bytes = 1u16.to_le_bytes().to_vec();
        bytes.extend_from_slice(&len.to_le_bytes());
        bytes.resize(200, b'a');
        assert_bounded("section du corps", &bytes, || {
            assert_eq!(
                entry::decode_body(&bytes, &mut Budget::new()).err(),
                Some(FormatError::Truncated)
            );
        });
    }
}

#[test]
fn remplissage_et_entete_annoncent_4_gio() {
    for len in HUGE {
        let mut bytes = vec![0u8; 256];
        bytes[..4].copy_from_slice(&len.to_le_bytes());
        assert_bounded("remplissage", &bytes, || {
            assert!(pad::unpad(&bytes).is_err());
        });
        let mut h = vec![0u8; 300];
        h[..8].copy_from_slice(head::MAGIC);
        h[8] = 1;
        h[16] = 1;
        h[32] = 1;
        h[248..252].copy_from_slice(&len.to_le_bytes());
        assert_bounded("en-tête", &h, || {
            assert_eq!(head::read_header(&h).err(), Some(FormatError::BadLength));
        });
    }
}

/// Un catalogue valide de `n` enregistrements réserve exactement `n`
/// enregistrements d'un coup : pas de réallocation par doublement.
#[test]
fn reservation_exacte_pour_un_catalogue_valide() {
    let mut rng = obsidienne_fuzz::rng::Rng::new(7);
    let mut records: Vec<_> = (0..10)
        .map(|_| obsidienne_fuzz::generate::record(&mut rng))
        .collect();
    records.sort_by_key(|r| r.id);
    let cat = obsidienne_format::Catalogue {
        settings: obsidienne_format::Settings::DEFAULT,
        records,
    };
    let bytes = catalogue::encode(&cat).unwrap().expose().to_vec();
    let (largest, _) = allocations(|| {
        assert!(catalogue::decode(&bytes, &mut Budget::new()).is_ok());
    });
    assert_eq!(largest, 10 * size_of::<obsidienne_format::Record>());
}
