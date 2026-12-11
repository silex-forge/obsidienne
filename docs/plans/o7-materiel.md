# Jalon O.7 — Matériel : TPM et clé matérielle (0.8.0)

Conception : D9 (K_wrap scellé), D15 (compteur monotone), V8, V12. Attend :
[O.4](o4-silex-texte.md), et dans Silex le pilote `tpm` (CRB ou TIS), le
démarrage mesuré par Galet, les emplacements TPM et clé matérielle
d'`accountd` ([CPT] §6.4).

## Ce qu'il prouve

Que le retour arrière du **disque entier** est détecté (compteur monotone du
TPM), et que la clé des secrets (K_wrap) ne sort jamais en clair d'une
machine dont la chaîne de démarrage a changé.

## Livrables

- Compteur anti-retour du coffre dans un index NV monotone du TPM, en plus
  d'`accountd` ; refus `Rollback` si le TPM est en avance sur le fichier.
- K_wrap mêlée à un secret scellé au TPM sous une politique de PCR ; VWK
  mêlée à la sortie `hmac-secret` d'une clé FIDO2 (si un pilote USB existe).
- Nouvelle version du format pour les emplacements correspondants.

## Critère de fin

Sur matériel réel : restaurer une image disque ancienne → refus ; modifier
la chaîne de démarrage → K_wrap inaccessible, message nommé ; procédure de
récupération documentée et éprouvée.
