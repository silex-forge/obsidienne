# Jalon O.5 — Le coffre au bureau : remplissage et `vault-ui` (0.6.0)

Conception : D1, D3, D4, D5, D17, D18, §3.1 ; interfaces X3, X5, X9 à X12 ;
questions Q5, Q6, Q13. Attend : [O.4](o4-silex-texte.md), et dans Silex le
jalon **6.5** (connexion graphique, verrouillage, approbations en interface),
le compositeur (`silex-comp-core`) avec focus, séries d'événements et couche
système, le presse-papiers par session ; Jaspe (`MaskedText`, composants) ;
Géode (identité d'application et capacité `browser` au manifeste).

## Ce qu'il prouve

Qu'une application reçoit le secret qui lui est lié, une fois, après un choix
de l'utilisateur dans la couche système, et rien d'autre ; que le coffre
n'apparaît dans aucune capture ; que le presse-papiers ne fuit pas.

## Livrables

- `silex-proto-fill` 1.0 (messages de la conception §3.1, figés avec le
  compositeur ; `BadMessage`, `hello` versionné).
- `vault-ui` (rôle `system-ui`) : liste, fiche, générateur, sélecteur de
  remplissage (focus initial sur « Refuser »), réglages ; catalogues `vault.*`.
- Bibliothèque cliente pour les applications (demande de remplissage).

## Scénarios QEMU (critère de fin)

- `vault-fill` : une application liée reçoit son secret, une autre ne voit pas
  l'entrée ; aucun événement clavier émis pendant le remplissage.
- `vault-no-gesture` : demande sans geste récent → `Declined`.
- `vault-capture` : capture de l'écran pendant le sélecteur → surface absente.
- `vault-clipboard` : presse-papiers coupé par défaut ; activé : un seul
  collage, effacé à 30 s, invisible à `clipboard-read`.
- `vault-lock-screen` : verrouillage d'écran → `Locked`, clés effacées.
- Lecteur d'écran : « mot de passe, 20 caractères », jamais le contenu.
