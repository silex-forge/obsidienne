//! Propriétés, fuzzing déterministe et vecteurs d'Obsidienne, sur l'hôte.
//!
//! Rien ici n'est cryptographique : le générateur SplitMix64 ne sert qu'à
//! fabriquer des cas reproductibles. Toutes les clés et phrases produites
//! sont des **vecteurs de test**.

pub mod fixtures;
pub mod generate;
pub mod mutate;
pub mod reference;
pub mod rng;
pub mod targets;
