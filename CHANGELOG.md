# Journal des versions

Chaque version a son entrée, la plus récente en tête. Format :
`## X.Y.Z — AAAA-MM-JJ · « titre »`.

## 0.1.0 — 2026-12-11 · « La pierre noire »

Naissance d'Obsidienne, le coffre de mots de passe de Silex : conception,
format et plans ; aucun code.

- **Conception** (`docs/design/conception.md`) : modèle de menace en tête,
  22 attaques (V1 à V22) chacune avec sa défense et le test qui la prouvera ;
  décisions D1 à D27 (raison, écarté, coût d'une erreur) : aucune application
  ne lit le coffre, remplissage accordé dans la couche système et remis une
  fois, lié à l'identité de l'application ou à l'origine exacte du site ;
  `vaultd` confiné, un par session, sans réseau ; coffre ouvert avec la session,
  clés effacées au verrouillage de l'écran ; réauthentification pour révéler,
  copier, exporter ; coffre renforcé facultatif ; une clé par entrée ; tout
  chiffré, adresses et titres compris ; presse-papiers coupé par défaut ;
  agent SSH à l'étape 7 ; clés d'accès plus tard ; interfaces attendues de
  Silex, Ardoise, Jaspe, Géode et Basalte (X1 à X14).
- **Format v1** (`docs/design/format.md`), première spécification à l'octet :
  en-tête, catalogue, entrées, export, anti-retour arrière, écriture
  atomique, plafonds, vecteurs à produire ; état d'audit **vérifié** des
  primitives et des crates : `chacha20poly1305` audité par NCC Group en 2020
  sur la série 0.3 (pas sur la 0.11 employée), `argon2` jamais audité,
  `hkdf`, `sha2`, `zeroize`, `subtle` sans audit connu ; compensations
  exigées (vecteurs officiels, vérification croisée indépendante).
- **Questions ouvertes** Q1 à Q14, chacune avec sa recommandation (dont Q1 :
  accepter l'écart d'audit d'`argon2`).
- **Plans** : découpage O.1 à O.7 et règles communes ; plans détaillés de O.1
  (format et cryptographie) et O.2 (moteur), une page pour O.3 à O.7.
- README, licences MIT et Apache-2.0, `NOTICE`, `VERSION` ; `check.sh` et
  intégration continue : liens et ancres des documents, version, journal, et
  refus de tout chemin de machine ou adresse électronique dans les fichiers
  suivis.
