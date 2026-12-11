//! Imprime les trois coffres de test (`tests/vecteurs/coffres.txt`).
//! Vecteurs de test seulement.

use std::process::ExitCode;

fn main() -> ExitCode {
    match obsidienne_fuzz::fixtures::render() {
        Ok(text) => {
            print!("{text}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("obsidienne-vecteurs : {e:?}");
            ExitCode::FAILURE
        }
    }
}
