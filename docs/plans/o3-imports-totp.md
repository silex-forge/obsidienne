# Jalon O.3 — Imports étrangers et TOTP, sur l'hôte (0.4.0)

Conception : D20, D21 ; questions Q3, Q4, Q7, Q10. Attend : [O.2](o2-moteur.md).

## Ce qu'il prouve

Qu'un coffre d'un autre gestionnaire entre dans Obsidienne sans qu'un fichier
hostile puisse faire plus que se faire refuser, et que les codes TOTP sont
exacts.

## Livrables

- `crates/obsidienne-import` (`no_std` + `alloc`) : KDBX 4 (Argon2d et
  Argon2id, AES-KDF refusé au-delà d'un plafond de tours, ChaCha20 et
  AES-256-CBC, HMAC de blocs, en-tête interne [S3]) ; export JSON de Bitwarden
  (clair, et chiffré par mot de passe) ; CSV aux en-têtes de 1Password, Chrome,
  Firefox et générique. Sortie : `EntryDraft` du moteur, rapport d'import
  (comptes, champs ignorés, **jamais** de déclencheur, script ni réglage).
- `crates/obsidienne-totp` (`no_std`) : HOTP (RFC 4226) et TOTP (RFC 6238),
  SHA-1, SHA-256, SHA-512, 6 à 8 chiffres.
- Nouvelles dépendances à évaluer et lister avant tout code : `aes`, `cbc`
  (KDBX), `hmac`, `sha1` ; état d'audit vérifié comme au format §4.
- Liste de mots française (Q3), si une source libre est trouvée.

## Tâches (principales, TDD)

1. TOTP : vecteurs de la RFC 4226 annexe D et de la RFC 6238 annexe B.
2. CSV : grammaire RFC 4180 stricte, champs entre guillemets, sauts de ligne
   dans un champ, en-têtes reconnus ; bornes (`MAX_ENTRIES`, tailles du format).
3. Bitwarden JSON clair puis chiffré : exports fabriqués **localement** avec
   des données de démonstration, rangés comme vecteurs de test.
4. KDBX 4 : fichiers fabriqués localement par KeePassXC avec des données de
   démonstration ; `attaque_v21_declencheur_ignore`.
5. Fuzzing d'une heure par analyseur ; mutations.

## Critère de fin

Porte verte ; chaque analyseur fuzzé une heure sans plantage ; vecteurs TOTP
des RFC ; import d'un coffre KeePassXC et d'un export Bitwarden de
démonstration à l'identique (titres, identifiants, mots de passe, notes,
TOTP, champs).
