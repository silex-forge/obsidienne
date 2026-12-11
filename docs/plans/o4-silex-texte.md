# Jalon O.4 — Obsidienne sur Silex, en texte (0.5.0)

Conception : D2, D6, D7, D15, §6.1 ; interfaces X1 à X8, X14. Attend :
[O.2](o2-moteur.md) (O.3 souhaité), et dans Silex : jalon **3.8** (`accountd`,
`sessiond`, connexion en console, séquence d'attention), jalon **3.9**
(chiffrement par utilisateur dans Ardoise), le service `fs` sur Ardoise avec
`rename` remplaçant, `permd` (3.6), `rt::random`.

## Ce qu'il prouve

Que le coffre fonctionne sur Silex avec la sécurité de la conception, sans
bureau : un `vaultd` par session, sa clé reçue d'`accountd` et effacée au
verrouillage, réauthentification par le chemin de confiance de la console.

## Livrables (dans le dépôt Silex, à partir des crates d'Obsidienne)

- `vaultd` (service SV, un par session, lancé par `sessiond`) ; `vault-parse`
  (processus sans capacité, deux `Memory`) pour les imports.
- Commande `vault` du shell : `vault add`, `vault generate`, `vault list`,
  `vault show` (réauthentification), `vault export`, `vault import`,
  `vault lock`, et plus tard `vault totp` (si O.3 est fait).
- Implantations de `Store` (Ardoise), `Counter` et `TicketVerifier`
  (`accountd`), `MonotonicClock` (`rt`).

## Dépendances à confirmer avec Silex avant de commencer

X1 (VSK), X2 (48 octets), X3 (`ReauthTicket` en console), X4, X6, X7 (pas de
vidage mémoire, pas de pagination), X8, X14 (révocation de `Memory`).

## Scénarios QEMU (critère de fin)

- `vault-basic` : ajouter, générer, lister, afficher après réauthentification.
- `vault-lock` : `lock` de session → `vaultd` répond `Locked` ; déverrouiller
  rouvre le coffre.
- `vault-reauth-sas` : un programme qui imite l'invite ne reçoit pas la
  séquence d'attention.
- `vault-rollback` : `head` ancien restauré → refus nommé à l'ouverture.
- `vault-import-fuzz` : import hostile → `vault-parse` meurt, `vaultd`
  continue.
- `vault-two-users` : le coffre d'Alice est illisible depuis la session de Bob.
