# Obsidienne — questions ouvertes

Version du document : 0.1.0 (2026-12-11). Chaque question porte une
**recommandation** ; tant qu'elle n'est pas tranchée par le propriétaire, la
recommandation est ce que les plans supposent. Références : [conception](conception.md),
[format](format.md).

## Q1 — `argon2` n'a jamais été audité : l'accepter ?

La règle de Silex veut des primitives **auditées**. Vérifié le 2026-12-11 :
`argon2` (RustCrypto) n'a jamais été audité (un mainteneur le dit, [S15]) ;
`hkdf`, `sha2`, `zeroize` et `subtle` n'ont aucun audit connu ;
`chacha20poly1305` a été audité par NCC Group en 2020, sur la série 0.3, pas
sur la 0.11 employée (format §4). Les implantations auditées d'Argon2id sont en
C (libsodium, référence).

- (a) Accepter les crates RustCrypto, compensées par les vecteurs officiels et
  une vérification croisée figée (format §4) — l'écart est écrit, comme celui
  de Géode pour SLH-DSA.
- (b) Lier libsodium par FFI dans `vaultd` (C, `unsafe`, chaîne de
  construction C dans Silex).
- (c) Financer ou attendre un audit d'`argon2` avant O.4 (premier usage sur
  Silex).

**Tranchée le 2026-12-11 : (a), et (c) avant toute 1.0.** Écart assumé,
écrit en clair dans le README ; crates épinglées exactement (format §4) ;
vecteurs officiels ; vérification croisée contre la référence C d'Argon2 et
contre OpenSSL par vecteurs engendrés hors du dépôt (D28) ; audit exigé avant toute 1.0. Pour le
bloc laissé sur la pile par `hkdf` : voir Q9.

Recommandation d'origine : (a) maintenant, et (c) avant la 1.0. Argon2id ne sert
qu'au coffre renforcé et à l'export ; le coffre ordinaire n'en dépend pas
directement (c'est `accountd` qui l'emploie, avec la même crate : la question
vaut aussi pour Silex).

## Q2 — Le nombre d'entrées est visible à qui voit le dossier

Un fichier par entrée laisse voir leur nombre et la date de leurs
changements (D12). Sous Ardoise chiffré, seul `fs` le voit.

- (a) Accepter.
- (b) Un fichier unique, ou des entrées regroupées par paquets de taille fixe
  (plus d'écritures, plus de code).

**Recommandation : (a).** La menace est un `fs` compromis, déjà capable de
déni de service ; le nombre d'entrées vaut peu à côté.

## Q3 — Liste de mots française pour les phrases de passe

La liste longue de l'EFF (anglaise) est publiée sous licence CC BY 3.0 US
(non vérifié ici : à vérifier avant de l'embarquer, avec l'attribution dans
`NOTICE`). Une liste française de 7 776 mots, sans homophones ni mots
blessants, sous licence permissive, n'a pas été trouvée.

**Tranchée en partie le 2026-12-11** : aucune liste dont la licence n'est pas
confirmée n'est embarquée. Le générateur de phrases prend la liste **en
paramètre** ; O.2 livre le générateur de mots de passe et l'interface de
liste. **Reste ouvert** : quelle liste anglaise et quelle liste française,
licence vérifiée.

## Q4 — TOTP dans le même coffre que le mot de passe ?

Ranger le TOTP d'un site avec son mot de passe ramène deux facteurs à un pour
qui ouvre le coffre.

**Recommandation** : permis (c'est ce que l'utilisateur attend), avec un
avertissement à l'ajout et la possibilité d'un **second coffre** (renforcé)
pour les TOTP ; décider à O.3 si le moteur gère plusieurs coffres par
utilisateur (le format le permet déjà : un dossier par coffre).

## Q5 — Fenêtre de grâce après une réauthentification

D7 exige un ticket par action. Révéler trois mots de passe de suite demande
trois saisies.

**Recommandation** : pas de fenêtre en O.2 ; mesurer la gêne en O.5 et, si
besoin, une fenêtre de 60 s **pour révéler seulement**, jamais pour exporter.

## Q6 — Le presse-papiers, activable par qui ?

D17 le coupe par défaut. Un administrateur peut-il l'interdire pour tous ?

**Recommandation** : réglage par utilisateur en O.5 ; politique
d'administration quand Silex aura ses politiques (après 6.5).

## Q7 — Exporter vers KDBX 4 ?

Utile pour quitter Obsidienne (portabilité), mais écrire KDBX ajoute une
surface (AES-KDF, en-tête interne, HMAC de blocs).

**Recommandation** : lecture de KDBX 4 à O.3 ; écriture seulement si le
besoin est exprimé ; l'export d'Obsidienne et le CSV (derrière
avertissement) suffisent pour partir.

## Q8 — Garder une crate d'effacement en réserve ?

D24 emploie `zeroize`. Si elle devait être retirée, une crate minuscule
`obsidienne-efface` (`write_volatile` puis barrière de compilation, quelques
lignes d'`unsafe` justifiées, testées sous Miri) la remplacerait.

**Recommandation** : ne pas l'écrire (YAGNI) ; la décrire ici suffit.

## Q9 — Copies laissées par les crates tierces

`hkdf` laisse un bloc de sortie sur la pile dans `expand_multi_info` [S16] ;
d'autres copies (registres, pile des primitives) échappent à `zeroize`.

**Recommandation** : n'appeler que `expand` simple ; à O.1, mesurer sous
Miri ou par un test qui relit la pile ce qui reste après une dérivation ; si
une copie de clé subsiste, effacer explicitement une zone de pile après
chaque dérivation sensible (technique connue, sans `unsafe` : écrire un
tableau local puis l'effacer) et signaler le défaut en amont.

**Mesuré à O.1 (0.1.1)** : un test hors Miri relit 64 Kio de pile morte
après une dérivation. Crate `hkdf` nue : **cinq** copies de la clé dérivée.
`hkdf_sha512` d'Obsidienne, qui appelle `scrub_stack` (16 Kio de pile
réécrits, sans `unsafe`) après chaque dérivation, chaque Argon2id et chaque
AEAD : **aucune**. Reste hors de portée : les registres, et une copie que
déplacerait le compilateur au-delà de 16 Kio de profondeur (non observée).
Le défaut amont reste ouvert (KDFs#215) ; le témoin du test signalera sa
correction. **Fermée** pour O.1.

## Q10 — Un coffre par utilisateur, ou plusieurs ?

**Recommandation** : un coffre par défaut ; plusieurs coffres seulement si Q4
le demande (O.3).

## Q11 — Phrase du coffre renforcé oubliée

La clé de récupération des comptes ([CPT] §12) rouvre UMK, donc VSK, mais pas
la phrase renforcée : le coffre renforcé est alors **perdu**.

**Tranchée le 2026-12-11 : oui**, clé de récupération **facultative**,
prévue dans le format v1 (format §5.1.1 : emplacement d'enveloppe
supplémentaire, nul = pas de récupération). Coût : une surface de plus à
tester (récupération refusée sans la clé ; clé jamais dérivable de la phrase).

Recommandation d'origine : l'assumer et le dire à l'activation ; proposer une
**clé de récupération du coffre** (24 groupes de 4 caractères en base 32 de
Crockford, comme les comptes) qui ouvre une seconde enveloppe de VK. C'est
un champ de plus dans `head` : si la décision tombe après O.1, qui fige la
version 1 du format, elle fera la version 2 (migration écrite, pas de
rupture silencieuse).

## Q12 — Qui normalise les phrases ?

Obsidienne ne normalise pas (pas de tables Unicode dans `no_std`, format §2.2).
Si la saisie d'export se fait sur une autre machine que celle de l'import, la
forme NFC doit être la même.

**Recommandation** : le chemin de saisie de confiance de Silex normalise en NFC,
pour la session comme pour le coffre (exigence à joindre à X3).

## Q13 — `OneShot` : révocation d'une `Memory` par Basalte ?

D3 veut un secret lisible une fois. Si Basalte ne sait pas révoquer une
capacité `Memory` après une lecture, `vaultd` réécrit la zone à zéro au bout
de 5 s — l'application a pu la lire plusieurs fois entre-temps.

**Tranchée le 2026-12-11** : inscrite comme exigence envers Basalte (X14) ;
O.1 et O.2 sont conçus sans en dépendre (le moteur rend un `SecretBundle` à
son appelant ; la `Memory` scellée est l'affaire de `vaultd`, O.4).

## Q14 — Engager la clé par une empreinte, ou par un AEAD qui engage ?

D11 range l'empreinte SHA-256 de chaque entrée dans le catalogue authentifié.
Le catalogue lui-même et l'enveloppe de VK ne sont protégés que par
XChaCha20-Poly1305, qui n'engage pas la clé ; la menace (un attaquant qui
**connaît** deux clés du coffre) est hors du modèle.

**Recommandation** : en rester là ; revoir si un AEAD qui engage la clé est un
jour audité en Rust.

## Q15 — Paramètres d'Argon2id par défaut, sur le matériel de Silex

Mesuré à O.1 sur l'hôte, chargé, avec la crate `argon2` mono-fil (sa fonction
`parallel` tirerait `rayon`, une dépendance de plus, refusée par D10).
Résultats : 618 ms pour 64 Mio et 2,6 s pour 256 Mio (le défaut actuel :
t = 3, p = 4). `p = 4` n'apporte rien sans parallélisme ; il garde seulement
la compatibilité des vecteurs.

**Recommandation** : remesurer à O.4 sur Silex. Viser environ 1 s pour
ouvrir le coffre renforcé, en réglant d'abord m (défense contre les
attaques massivement parallèles), puis t. Les paramètres sont écrits dans
l'en-tête : un changement de défaut ne touche que les coffres neufs.
