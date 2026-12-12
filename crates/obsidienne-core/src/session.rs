//! Le coffre tel qu'un service le tient (conception D5) : verrouillé ou
//! ouvert, et verrouillé de lui-même après un temps sans demande.
//!
//! [`Locked`] et [`Open`] disent l'état dans le type ; [`Vault`] porte l'un
//! ou l'autre et fait la bascule. Toute demande passe par [`Vault::open`],
//! qui verrouille d'abord un coffre resté sans demande plus longtemps que
//! son réglage (`Settings::inactivity_s`), puis refuse par
//! [`VaultError::Locked`] si le coffre est verrouillé. Verrouiller efface
//! les clés à leur place : rien d'elles ne reste dans un bloc libéré.

use alloc::boxed::Box;

use obsidienne_format::crypto::Key32;

use crate::clock::Instant;
use crate::counter::Counter;
use crate::store::Store;
use crate::ticket::TicketVerifier;
use crate::vault::{Locked, Open, VaultError};

enum State<S: Store, C: Counter, T: TicketVerifier> {
    Locked(Locked<S, C, T>),
    /// En boîte : un coffre ouvert est bien plus gros qu'un coffre
    /// verrouillé. Les clés, elles, ne bougent pas (Onyx les tient en
    /// boîte) : les déplacer d'ici n'en fait aucune copie.
    Open(Box<Open<S, C, T>>),
}

/// Coffre verrouillé ou ouvert.
pub struct Vault<S: Store, C: Counter, T: TicketVerifier> {
    /// `None` seulement le temps d'une bascule.
    state: Option<State<S, C, T>>,
    /// Dernière demande servie.
    last: Instant,
}

impl<S: Store, C: Counter, T: TicketVerifier> Vault<S, C, T> {
    /// Coffre verrouillé.
    pub fn new(locked: Locked<S, C, T>) -> Self {
        Self {
            state: Some(State::Locked(locked)),
            last: Instant::from_millis(0),
        }
    }

    /// Coffre déjà ouvert (il vient d'être créé), à l'instant `now`.
    pub fn adopt(open: Open<S, C, T>, now: Instant) -> Self {
        Self {
            state: Some(State::Open(Box::new(open))),
            last: now,
        }
    }

    /// Ouvre le coffre verrouillé. `vsk` est effacée au retour.
    ///
    /// # Errors
    /// [`VaultError::AlreadyOpen`] si le coffre est ouvert (la clé n'est
    /// alors pas vérifiée) ; les refus de [`Locked::open`], le coffre
    /// restant verrouillé.
    pub fn unlock(
        &mut self,
        vsk: Key32,
        passphrase: Option<&[u8]>,
        now: Instant,
    ) -> Result<(), VaultError> {
        match self.state.take() {
            Some(State::Locked(locked)) => match locked.open(vsk, passphrase) {
                Ok(open) => {
                    self.state = Some(State::Open(Box::new(open)));
                    self.last = now;
                    Ok(())
                }
                Err((locked, error)) => {
                    self.state = Some(State::Locked(locked));
                    Err(error)
                }
            },
            other => {
                self.state = other;
                Err(VaultError::AlreadyOpen)
            }
        }
    }

    /// Verrouille : les clés et le catalogue sont effacés. Sans effet sur
    /// un coffre verrouillé.
    pub fn lock(&mut self) {
        self.state = match self.state.take() {
            Some(State::Open(open)) => Some(State::Locked(open.lock())),
            other => other,
        };
    }

    /// Vrai si le coffre est ouvert (sans regarder l'heure).
    pub fn is_open(&self) -> bool {
        matches!(self.state, Some(State::Open(_)))
    }

    /// Verrouille le coffre s'il est resté sans demande aussi longtemps que
    /// son réglage. À appeler aussi sans demande, sur une minuterie.
    pub fn tick(&mut self, now: Instant) {
        let idle_ms = match &self.state {
            Some(State::Open(open)) => u64::from(open.settings().inactivity_s).saturating_mul(1000),
            _ => return,
        };
        if now.since(self.last) >= idle_ms {
            self.lock();
        }
    }

    /// Le coffre ouvert, pour une demande à l'instant `now` ; la demande
    /// compte comme une activité.
    ///
    /// # Errors
    /// [`VaultError::Locked`] si le coffre est verrouillé, ou vient de
    /// l'être pour inactivité.
    pub fn open(&mut self, now: Instant) -> Result<&mut Open<S, C, T>, VaultError> {
        self.tick(now);
        match &mut self.state {
            Some(State::Open(open)) => {
                self.last = now;
                Ok(open)
            }
            _ => Err(VaultError::Locked),
        }
    }

    /// Verrouille et rend le coffre verrouillé.
    pub fn into_locked(mut self) -> Option<Locked<S, C, T>> {
        self.lock();
        match self.state.take() {
            Some(State::Locked(locked)) => Some(locked),
            _ => None,
        }
    }
}

impl<S: Store, C: Counter, T: TicketVerifier> core::fmt::Debug for Vault<S, C, T> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(if self.is_open() {
            "Vault(ouvert)"
        } else {
            "Vault(verrouillé)"
        })
    }
}
