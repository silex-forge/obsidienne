//! Émetteur de tickets simulé : usage unique, durée de vie, action liée.

#![allow(clippy::unwrap_used)]

use obsidienne_core::clock::Instant;
use obsidienne_core::ticket::{
    Action, MemTickets, REAUTH_TTL_MS, ReauthTicket, TicketError, TicketVerifier,
};

const ID: [u8; 16] = [3; 16];
const T0: Instant = Instant::from_millis(5_000);

fn copy(ticket: &ReauthTicket) -> ReauthTicket {
    ReauthTicket::from_bytes(*ticket.bytes())
}

#[test]
fn instants_measure_without_going_back() {
    assert_eq!(Instant::from_millis(7_500).since(T0), 2_500);
    assert_eq!(T0.since(Instant::from_millis(7_500)), 0);
    assert_eq!(T0.since(T0), 0);
    assert!(T0 < Instant::from_millis(5_001));
}

#[test]
fn a_ticket_is_valid_once_for_its_action() {
    let mut tickets = MemTickets::new();
    let action = Action::Reveal(ID);
    let ticket = tickets.issue(action, T0);
    let again = copy(&ticket);
    assert_eq!(tickets.reauth(&ticket, &action, T0), Ok(()));
    assert_eq!(
        tickets.reauth(&again, &action, T0),
        Err(TicketError::Unknown)
    );
}

#[test]
fn tickets_are_distinct_and_independent() {
    let mut tickets = MemTickets::new();
    let (a, b) = (Action::Reveal(ID), Action::Delete(ID));
    let (first, second) = (tickets.issue(a, T0), tickets.issue(b, T0));
    assert_ne!(first.bytes(), second.bytes());
    // Présentés dans l'autre ordre, chacun vaut pour son action.
    assert_eq!(tickets.reauth(&second, &b, T0), Ok(()));
    assert_eq!(tickets.reauth(&first, &a, T0), Ok(()));
}

#[test]
fn a_forged_ticket_is_unknown() {
    let mut tickets = MemTickets::new();
    let real = tickets.issue(Action::Reveal(ID), T0);
    let forged = ReauthTicket::from_bytes([0; 32]);
    assert_eq!(
        tickets.reauth(&forged, &Action::Reveal(ID), T0),
        Err(TicketError::Unknown)
    );
    // Le vrai n'a pas été consommé par l'essai du faux.
    assert_eq!(tickets.reauth(&real, &Action::Reveal(ID), T0), Ok(()));
}

#[test]
fn a_ticket_expires_after_thirty_seconds() {
    assert_eq!(REAUTH_TTL_MS, 30_000);
    let mut tickets = MemTickets::new();
    let action = Action::Delete(ID);
    let at_limit = tickets.issue(action, T0);
    let late = tickets.issue(action, T0);
    let limit = Instant::from_millis(35_000);
    assert_eq!(tickets.reauth(&at_limit, &action, limit), Ok(()));
    let after = Instant::from_millis(35_001);
    let again = copy(&late);
    assert_eq!(
        tickets.reauth(&late, &action, after),
        Err(TicketError::Expired)
    );
    // Refusé, il est consommé quand même.
    assert_eq!(
        tickets.reauth(&again, &action, T0),
        Err(TicketError::Unknown)
    );
}

#[test]
fn a_ticket_is_bound_to_its_action_and_entry() {
    let mut tickets = MemTickets::new();
    for (issued, presented) in [
        (Action::Reveal(ID), Action::Delete(ID)),
        (Action::Delete(ID), Action::Delete([4; 16])),
    ] {
        let ticket = tickets.issue(issued, T0);
        let again = copy(&ticket);
        assert_eq!(
            tickets.reauth(&ticket, &presented, T0),
            Err(TicketError::WrongAction)
        );
        assert_eq!(
            tickets.reauth(&again, &issued, T0),
            Err(TicketError::Unknown)
        );
    }
}

#[test]
fn a_borrowed_verifier_reaches_the_original() {
    fn present<T: TicketVerifier>(
        mut tickets: T,
        ticket: &ReauthTicket,
    ) -> Result<(), TicketError> {
        tickets.reauth(ticket, &Action::Reveal(ID), T0)
    }
    let mut tickets = MemTickets::new();
    let ticket = tickets.issue(Action::Reveal(ID), T0);
    let again = copy(&ticket);
    assert_eq!(present(&mut tickets, &ticket), Ok(()));
    assert_eq!(present(&mut tickets, &again), Err(TicketError::Unknown));
}

#[test]
fn a_ticket_does_not_show_its_bytes() {
    let ticket = MemTickets::new().issue(Action::Reveal(ID), T0);
    assert_eq!(format!("{ticket:?}"), "ReauthTicket(…)");
}
