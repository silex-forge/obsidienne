# Jalon O.6 — Agent SSH (0.7.0)

Conception : D22 ; interfaces X5 (`vault:ssh-sign`), X13. Attend :
[O.5](o5-bureau.md) pour la confirmation en interface (O.4 suffit en texte),
et dans Silex le jalon **7.7** (client SSH) ; la crate Ed25519 que Silex
choisira pour tout le système (une seule).

## Ce qu'il prouve

Qu'une clé SSH privée ne quitte jamais `vaultd` : le client SSH obtient des
signatures, chacune confirmée (ou approuvée pour la session, au choix de
l'utilisateur), et rien d'autre.

## Livrables

- Section 0x0005 du corps d'une entrée (clé SSH) : sortie de « réservée »,
  par une **nouvelle version du format** (migration écrite) ; génération
  Ed25519, import OpenSSH (format `openssh-key-v1`, clair et chiffré par
  bcrypt-pbkdf — dépendance à évaluer).
- `vault:ssh-sign(clé)` : message de signature, confirmation, politique de
  session.

## Critère de fin

Vecteurs Ed25519 (RFC 8032) ; scénario QEMU `vault-ssh` : `ssh` vers un hôte
de test signe par l'agent ; une seconde application sans la ressource
n'obtient rien ; la clé privée n'apparaît dans aucun message hors de `vaultd`.
