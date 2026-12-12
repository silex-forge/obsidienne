# Journal des versions

Chaque version a son entrée, la plus récente en tête. Format :
`## X.Y.Z — AAAA-MM-JJ · « titre »`.

## 0.2.12 — 2026-12-12 · « Le verrou »

Jalon O.2, tâches 8 et 10 : verrouillage, inactivité, réglages (décisions D5
et D17).

- Module `session` : `Vault` porte un coffre verrouillé ou ouvert et fait la
  bascule. Toute demande passe par `Vault::open(instant)` ; après `lock`,
  elle rend `VaultError::Locked`. `unlock` rouvre (une mauvaise clé laisse le
  coffre verrouillé et intact ; un coffre déjà ouvert rend `AlreadyOpen`
  sans vérifier la clé ni se fermer).
- `inactivite_verrouille` (horloge simulée) : le coffre se verrouille de
  lui-même quand il est resté sans demande aussi longtemps que son réglage
  (5 min par défaut) — une milliseconde avant, la demande est servie et
  repousse l'échéance ; à l'échéance exacte, le coffre est verrouillé et le
  reste. `Vault::tick` fait la même chose sans demande, sur une minuterie.
  Une horloge qui recule ne verrouille pas. Le réglage du catalogue est
  respecté (60 s dans l'essai) et survit au verrouillage.
- `verrou_efface_les_cles` (allocateur de test, hors Miri) : les trois clés
  du coffre (clé du coffre, clé du catalogue, clé d'enveloppe), retrouvées
  par le format, ne sont dans aucun bloc libéré par un verrouillage, par un
  verrouillage pour inactivité après une écriture, par une ouverture
  refusée, ni par un coffre ouvert qu'on lâche. Témoin : une clé libérée
  sans effacement est vue. Limite écrite dans le test : il ne voit pas la
  pile.
- `Open::configure(ticket, réglages, …)` change les réglages sur ticket
  `Action::Configure` ; seul `head` est réécrit.
  `politique_presse_papiers_coupe_par_defaut` : le presse-papiers est coupé
  à la création ; le permettre sans ticket valide est refusé
  (`ReauthRequired`) sans rien écrire ; un délai d'inactivité hors de 60 s
  à 24 h est refusé par le format avant toute écriture ; avec un ticket, le
  réglage change et survit à la réouverture.
- `attaque_v10_reveler_sans_reauth` couvre aussi `configure`.
- Format : `settings_out_of_bounds_are_not_written` écrit ce qui était déjà
  vrai — un réglage que la lecture refuserait ne s'écrit pas.
- Écart au plan : « `lock` puis tout appel → `Locked` » est tenu par
  `Vault` ; `Locked` et `Open` restent deux types, et un coffre verrouillé
  n'a aucune méthode qui touche aux entrées.
- Mutations sur `session` et `vault` : 52 mutants, 32 tués, 20 non viables,
  aucun survivant.

## 0.2.11 — 2026-12-12 · « Onyx 0.13.0 »

Bascule sur Onyx corrigé (v0.13.0, révision `aaf71fd`), seule, sans autre
fonctionnalité. **Toutes les clés dérivées changent** : le sel de HKDF est
désormais encadré dans `info`. Le format garde le numéro 1 (aucun coffre réel
n'existe ; il n'est figé qu'à la première version qui le déclare stable).

- `onyx.rev`, `Cargo.toml` et `Cargo.lock` épinglés sur
  `aaf71fd109be5e28343550d89aea143a65512af6`.
- Seul `obsidienne_format::crypto` a dû suivre l'interface d'Onyx. Les
  tirages : `RandomSource` d'Onyx a disparu ; le trait du même nom est
  maintenant celui d'Obsidienne (`fill`, `nonce`, `key`), servi par le
  générateur d'Onyx (`Generator`), ensemencé par une `EntropySource` qu'il
  contrôle à chaque tirage. Un nonce ne se fabrique plus autrement. Le
  module `crypto::once` sert les bancs d'essai (un générateur neuf par
  tirage).
- Argon2id : `KdfParams::new` seul, borné par construction (64 à 256 Mio, 3
  ou 4 passes, 1 à 4 voies) ; `KDF_POLICY` et `from_untrusted` disparaissent,
  la lecture refuse toujours un en-tête hors bornes avant tout calcul, et des
  paramètres hors bornes ne se construisent plus en écriture. Nouveau
  `limits::KDF_DEFAULT`, réglage d'un coffre renforcé neuf : 128 Mio, 3
  passes, 4 voies, **provisoire** (valeurs proposées par Onyx, non figées).
- `EmptyKeyMaterial` (matière d'entrée vide refusée par HKDF) : rendue telle
  quelle sous `FormatError::Crypto` ; le coffre ne dérive que de clés de
  32 octets.
- Vecteurs réengendrés : `coffres.txt` (trois coffres de test), `hkdf.txt`
  et `coffres-lus.txt`. Le lecteur indépendant (Python, OpenSSL, HChaCha20
  recalculé, hors du dépôt), adapté au nouvel encadrement d'après la
  spécification, a rouvert les trois coffres : 8 HKDF, 4 Argon2id, 3 coffres
  recoupés. `argon2id.txt` est inchangé.
- Les octets d'un coffre ne se recalculent plus (le générateur d'Onyx ne
  rejoue pas) : `coffres_de_test_figes` **rouvre** les coffres committés
  (clé de coffre attendue, même contenu qu'un coffre de test neuf, refus sans
  la phrase) au lieu de les réécrire à l'identique ;
  `coupure_a_chaque_ecriture` compare les états par titre ; l'identifiant
  tiré deux fois est rejoué par un tirage de test.
- Nouveau test `pile_morte_apres_argon2id` : après une dérivation, aucune
  copie de la clé dans 768 Kio de pile morte (témoin : des copies laissées
  jusqu'à 320 Kio sont vues). Vert en `dev` et en `release` ; **rouge si les
  dépendances sont compilées sans optimisation** (une copie, essai fait) :
  c'est le défaut d'Onyx 0.13.0 relevé par sa relecture, contenu ici par
  `[profile.dev.package."*"] opt-level = 3`, déjà en place. `check.sh` joue
  désormais le test `effacement` aussi en `release`.
- README : limites écrites (le contrôle « aucun C » est un garde-fou et non
  une garantie, quatre contournements connus ; effacement de la pile lié aux
  profils ; 48 Kio de pile réécrits par opération). Format §2.3, §3 et §9,
  dépendances à jour.

## 0.2.10 — 2026-12-12 · « La remise »

Jalon O.2, tâches 6 et 7 : remise sur consentement (décisions D1, D3, D4 ;
attaques V1 et V2) et réauthentification (D7 ; attaque V10).

- Module `fill`. `Open::candidates(who)` ne rend que le titre et
  l'identifiant de connexion des entrées liées au demandeur ; une entrée sans
  lien n'est candidate pour personne. `Open::release(ticket, entrée, champs,
  instant)` remet l'identifiant et le mot de passe demandés, rien d'autre.
- Le demandeur n'est jamais un argument de `release` : c'est celui que le
  ticket de consentement atteste (`TicketVerifier::consent`), et le secret ne
  part que si l'entrée lui est liée.
- `attaque_v1_demande_sans_ticket` : ticket jamais émis, réemployé, expiré
  (30 s et une milliseconde ; à 30 s il vaut encore), émis pour une autre
  entrée, ticket de réauthentification présenté comme consentement →
  `BadTicket`, sans une seule opération sur le dossier.
- `attaque_v2_identite_etrangere` : sept demandeurs munis d'un consentement
  valide mais non liés à l'entrée (autre application, autre origine, origine
  voisine, autre schéma, navigateur sans origine, entrée sans lien) →
  `NotBound`.
- Effacement (`tests/effacement.rs`, allocateur de test, hors Miri) : pendant
  une remise, une révélation, une écriture et un verrouillage, aucun bloc
  n'est libéré avec le mot de passe ou les notes en clair ; les notes,
  déchiffrées avec le mot de passe, ne sortent pas d'une remise.
- `ConsentTicket`, `TicketVerifier::consent`, `MemTickets::issue_consent`,
  `TicketError::WrongEntry`, `CONSENT_TTL_MS` (30 s). Un consentement et une
  réauthentification ne se remplacent pas l'un l'autre.
- `Open::bind(ticket, entrée, liens, …)` remplace les liens d'une entrée sur
  ticket `Action::Bind(entrée)` : seul `head` est réécrit, le fichier de
  l'entrée et sa version ne changent pas ; une identité `local.…` et un
  excès de liens sont refusés avant toute écriture. `upsert` continue de
  refuser tout changement de liens.
- `attaque_v10_reveler_sans_reauth` : révéler, supprimer et lier sans ticket,
  avec un ticket d'une autre action sur la même entrée, de la même action
  sur une autre entrée, expiré, réemployé, ou avec un consentement déguisé →
  `ReauthRequired`, sans lecture ni écriture.
- Écarts : le TOTP n'est pas encore remis (`FieldSet` n'a que l'identifiant
  et le mot de passe) ; `export` et `reinforce` recevront leur ticket avec
  les tâches 12 et 9.
- Mutations sur `fill`, `ticket` et `entries` : 35 mutants, 24 tués, 11 non
  viables, aucun survivant.

## 0.2.9 — 2026-12-12 · « Le lien exact »

Jalon O.2, tâche 5 : correspondance entre une entrée et un demandeur
(décision D3, attaques V2 et V7).

- Module `binding` : `AppId` (identifiant de Géode), `WebOrigin` (origine
  exacte, format §2.2), `Requester` (une application, ou une page dans un
  navigateur) et `matches(links, who)`. Une application ne correspond qu'à un
  lien `App` de son identité exacte ; une page ne correspond qu'à un lien
  `Web` de son origine exacte, octet pour octet. Une application et une page
  ne se croisent jamais : l'identité du navigateur n'ouvre aucune entrée, et
  une origine n'ouvre aucun lien d'application.
- `attaque_v7_origine_voisine` : treize origines voisines refusées (suffixe
  ajouté, autre schéma, autre port, sous-domaine, lettre en plus ou en moins,
  forme punycode), et un lien sur le port par défaut ne vaut pas pour un
  autre port. Une origine n'a qu'une écriture : majuscules, port par défaut
  écrit, barre finale, chemin et identifiants sont refusés à la construction
  par le format.
- Une identité `local.…` (application installée hors dépôt, que rien
  n'atteste) est refusée comme cible de lien : `upsert` rend
  `VaultError::LocalTarget`, avant toute écriture.
- Ce que le moteur ne vérifie pas, et qui revient au compositeur et à Géode :
  qu'un demandeur qui annonce une origine est bien déclaré `browser` dans son
  manifeste.
- Mutations sur `binding` et `entries` : 23 mutants, 20 tués, 3 non
  viables, aucun survivant.

## 0.2.8 — 2026-12-12 · « La coupure »

Jalon O.2, tâche 4 : écriture atomique (attaque V19).

- `coupure_a_chaque_ecriture` : pour une création, une modification et une
  suppression d'entrée, le dossier est coupé après chacune des opérations
  de l'écriture (5, 6 et 5 opérations), puis relu dans chaque état de panne
  (tout gardé, perdu depuis la dernière synchronisation, contenus non
  synchronisés tronqués). Le coffre rouvre toujours, sur l'état d'avant ou
  sur l'état d'après, jamais un mélange : écriture réussie → après ; refus
  du stockage → avant ; `Unsettled(NotDurable)` → après si le renommage a
  survécu, avant sinon. Le compteur anti-retour n'est jamais en avance sur
  le dossier, et il le rattrape à l'ouverture.
- L'ouverture efface les restes : `head.new` et tout fichier d'entrée que le
  catalogue ne cite pas (autre version d'une entrée citée, entrée inconnue).
  Après chaque coupure, le dossier rouvert ne contient que `head` et les
  fichiers cités (`attaque_v19_restes_effaces_a_l_ouverture` : un `head.new`
  valide de génération supérieure, planté dans le dossier, n'est pas pris).
- Le ramassage est fait au mieux : au-delà de `vault::MAX_NAMES` noms
  (2 × 4 096 + 2), le dossier est laissé tel quel et le coffre s'ouvre
  (`attaque_v19_dossier_inonde`) ; un effacement refusé ne ferme pas le
  coffre.
- Sous Miri, `coupure_a_chaque_ecriture` (une centaine d'ouvertures) et
  `attaque_v19_dossier_inonde` (8 195 fichiers) dépassent le plafond de
  durée : ils y sont ignorés, et la porte les compte à part ; le modèle n'y
  rejoue qu'une suite. Le moteur n'a aucun `unsafe` : ces tests prouvent une
  logique, que la machine réelle exécute en entier.
- Mutations sur `vault` : 37 mutants, 20 tués, 17 non viables, aucun
  survivant.

## 0.2.7 — 2026-12-12 · « Une seule porte vers Onyx »

Onyx est en cours de correction après sa seconde relecture (sel de HKDF
encadré, paramètres d'Argon2id vérifiés par construction, tirages par un
générateur interne) : ses octets dérivés changeront encore, et son
interface aussi. Obsidienne s'y prépare sans rien changer à son
comportement.

- `obsidienne_format::crypto` : seul module qui nomme `onyx_crypto`. Le
  format, le moteur, le banc de fuzzing et tous les tests passent par lui ;
  `obsidienne-core` et `obsidienne-fuzz` ne dépendent plus d'Onyx
  directement. Ce que le module ne réexporte pas n'est pas employé.
- `check.sh`, nouvelle étape « Onyx derrière un seul module » : un autre
  fichier Rust qui nomme `onyx_crypto`, ou une autre crate qui en dépend,
  est un échec.
- Spécification (format §9) : les vecteurs et les coffres de test ne sont
  pas des octets stables ; ils seront réengendrés à la prochaine révision
  d'Onyx. Le jalon O.2 ne sera clos que sur la révision corrigée.
- Octets, vecteurs et tests inchangés.

## 0.2.6 — 2026-12-12 · « La porte, encore »

Trois défauts de la porte de qualité, trouvés en la relisant, corrigés et
éprouvés par `scripts/essai-porte.sh`.

- **Miri** : un test marqué `ignore` (ou `cfg_attr(miri, ignore)`) était
  compté comme vert, alors que Miri ne l'avait pas exécuté : quatre cas en
  0.2.5, sur les 72 annoncés verts (`a_vault_holds_max_entries_and_no_more`
  du moteur, et trois tests du format, à 4 096 entrées, à Argon2id et à
  clairs de 4 Mio, ignorés sous Miri depuis O.1). Il est désormais compté
  et nommé **à part** (« N tests verts et M ignorés (non exécutés) ») ; un
  processus qui finit bien sans avoir ni exécuté ni ignoré son test est un
  échec.
- **Aucun C** : l'étape devient `no_c` (`scripts/porte.sh`) et
  `scripts/aucun-c.py`. Elle échouait à voir deux choses : un échec de
  `cargo tree` (masqué par `|| true` : liste vide, étape verte) et les
  crates **locales**, exclues de l'examen des scripts de construction (un
  `build.rs` du dépôt pouvait lancer un compilateur C sans la crate `cc`).
  Désormais : `cargo tree` qui échoue ou ne rend rien ne conclut rien, toute
  crate locale avec un script de construction ou un `links` est refusée,
  une source introuvable aussi.
- **Mutations** : `scripts/mutations.sh` lance `cargo mutants` et
  `scripts/verifier-mutations.py` relit `outcomes.json` : un mutant n'est
  tué que s'il a été **construit puis refusé par les tests** ; un échec de
  construction est « non viable », compté à part ; un arbre non muté qui
  échoue, un résultat absent ou vide ne concluent rien ; un survivant ou un
  délai dépassé font échouer. Les deux campagnes de 0.2.4 et 0.2.5 relues
  ainsi : 86 mutants, 62 tués, 24 non viables ; 55 mutants, 30 tués, 25 non
  viables.
- Essais ajoutés : test ignoré, test ni exécuté ni ignoré, `cargo tree` en
  échec ou vide, crate `-sys`, crate locale qui compile du C dans son
  `build.rs`, crate locale à `links`, source introuvable, échec de
  construction compté comme tué, arbre non muté en échec, survivant, délai,
  résultat absent. Le bloc d'essai des « mutants d'effacement », hérité
  d'Onyx et sans objet ici, est retiré.

## 0.2.5 — 2026-12-12 · « Les entrées »

Jalon O.2, tâche 3 : créer, modifier, révéler et supprimer une entrée.

- `obsidienne-core::entries` : `Open::upsert` crée une entrée (version 1,
  identifiant et clé d'entrée tirés de l'aléa) ou en écrit la version
  suivante, toujours sous une **nouvelle** clé d'entrée ; l'ancien fichier
  est effacé une fois le nouveau `head` en place. Liens et étiquettes sont
  triés et dédoublonnés. `Open::delete` et `Open::reveal` exigent un ticket.
  `Open::records` rend les enregistrements (tout sauf les secrets).
- `obsidienne-core::ticket` : `ReauthTicket` (opaque, ni `Clone` ni `Copy`,
  consommé par l'appel), `Action` (`Reveal(id)`, `Delete(id)` : le ticket est
  lié à l'action et à l'entrée), `TicketVerifier` (`accountd` sur Silex),
  `MemTickets` pour les tests (usage unique, 30 s, refus qui consomme). Tout
  refus du vérificateur est `ReauthRequired`, sans en dire la raison.
- Modifier une entrée ne change pas ses liens (`ReauthRequired`) : ils
  décident à qui le secret peut être remis, et les changer sera `bind`.
- Écriture : tout est préparé et vérifié en mémoire avant la première
  opération (un catalogue de 4 097 entrées, un mot de passe trop long, un
  aléa refusé n'écrivent rien) ; un échec avant le renommage laisse
  l'ancienne génération dans le dossier comme dans le moteur, et la même
  écriture reprise passe (les restes sont remplacés) ; après le renommage,
  `Unsettled(NotDurable)` ou `Unsettled(CounterBehind)` dit ce qui manque,
  et l'écriture suivante le rattrape. Une seule synchronisation couvre le
  fichier d'entrée et `head.new` (format §8 mis à jour).
- `obsidienne-core::clock` : `Instant`, monotone, donné par l'appelant.
- Propriété : 10 000 suites d'opérations à graine fixe (créer, modifier,
  supprimer, verrouiller et rouvrir) comparées à un modèle `BTreeMap` :
  mêmes entrées, versions, dates et secrets, et un dossier qui ne contient
  que ce que le catalogue cite.
- Le vérificateur de tickets est un paramètre du coffre :
  `Locked<S, C, T>`, `Open<S, C, T>`.
- Mutations sur `vault`, `entries`, `ticket` et `clock` : 55 mutants, 30
  tués, 25 non viables, aucun survivant.

## 0.2.4 — 2026-12-12 · « La serrure »

Jalon O.2, tâche 2 : créer, verrouiller et rouvrir un coffre.

- `obsidienne-core::vault` : `Locked` (le dossier et le compteur, aucune
  clé) et `Open` (clé du coffre, clés dérivées, catalogue déchiffré, effacés
  au verrouillage). `Locked::create` écrit un coffre vide de génération 1 ;
  `Locked::open` rend le coffre ouvert, ou le coffre verrouillé **intact**
  avec le refus : `Format(Authentication)` pour une mauvaise clé,
  `Format(Rollback)`, `Format(Forked)` ou `Format(CounterMissing)` pour un
  `head` que le compteur ne reconnaît pas (attaque V12 rejouée à travers le
  moteur), `Store(NotFound)` sans coffre.
- Le compteur anti-retour n'avance qu'**après** l'authentification : un
  `head` forgé de génération supérieure ne le pousse pas.
- Mise en place de `head` : `head.new` écrit et synchronisé, renommé, le
  renommage **synchronisé**, puis l'état rangé au compteur. La
  synchronisation du renommage manquait à la spécification (format §8,
  corrigé) : sans elle, une panne laissait l'ancien `head` sous un compteur
  en avance, et le coffre se refusait lui-même. Création coupée après
  chacune de ses quatre opérations, pour chaque état de panne : pas de
  coffre (la création reprend), ou le coffre entier.
- `create` refuse un dossier qui a déjà un `head` (`AlreadyExists`) et un
  compteur qui garde l'état d'un autre coffre (`StaleCounter`).
- `head` est lu sous sa borne : `limits::MAX_HEAD_FILE` (et
  `MAX_ENTRY_FILE` pour les fichiers d'entrée), ajoutés au format §2.3.
- `Store` et `Counter` valent aussi pour un emprunt (`&mut S`).
- Spécification : le format garde le numéro 1 tant qu'aucune version ne le
  déclare stable (écrit en tête de `format.md`).
- Mutations sur `vault`, `store` et `counter` : 86 mutants, 62 tués, 24 non
  viables, aucun survivant.

## 0.2.3 — 2026-12-11 · « Le dossier »

Jalon O.2, tâche 1 : stockage et compteur simulés, dans la nouvelle crate
`obsidienne-core` (`no_std` + `alloc`, sans `unsafe`).

- `Store` : dossier du coffre aux noms **typés** (`head`, `head.new`,
  `e/<id>-<version>`), analysés strictement (`FileName::parse` : hexadécimal
  minuscule, longueurs exactes, version non nulle) ; lecture bornée en
  octets et liste bornée en nombre de noms par l'appelant (un dossier
  hostile est refusé, `TooLarge`, sans rien ajouter) ; création exclusive,
  remplacement atomique, synchronisation explicite.
- `MemStore` : coupure après la n-ième opération qui modifie (la suivante
  et toute lecture échouent, l'état reste figé) ; état du disque après une
  panne selon ce qui avait été synchronisé (`Crash::Kept`, `Lost`, `Torn` :
  contenus non synchronisés tronqués). Servira à explorer chaque point de
  coupure (tâche 4).
- `Counter` et `MemCounter` : dernier enregistrement anti-retour, panne
  simulée.
- Aucune erreur ne porte le contenu d'un fichier ; messages en français.
- Porte : `obsidienne-core` sous Miri, construit pour `x86_64-unknown-none`,
  dans la CI de Miri et dans les mutations.
- Mutations du moteur : 50 mutants, 45 tués, 5 non viables, aucun survivant.
- README et plan O.2 (section « Avancement ») à jour.

## 0.2.2 — 2026-12-11 · « Le cadre »

Obsidienne passe à Onyx 0.7.1, corrigé de sa relecture adverse
(`onyx-review-1`). **Les octets du format changent** : toute clé dérivée
change, les coffres de test sont réengendrés ; aucun coffre réel n'existait.
Le numéro du format reste v1, jamais publié avec un vrai coffre.

- Onyx pris à la révision `075d531ec9c89fef9cd81acf5b7a4c7a78b1e070`
  (`onyx.rev`), **sans fonctionnalité par défaut** : seules `aead`, `hash`,
  `kdf`, `password` et `random` sont compilées (`hash` pour SHA-256 et la
  comparaison à temps constant de l'anti-retour et des empreintes) ; les
  signatures Ed25519 ne le sont pas. Une étape de `check.sh` vérifie que
  l'ensemble activé dans l'arbre est exactement celui-là.
- **Dérivations encadrées** (Onyx 0.4.0, conception d'Onyx N8) : chaque
  morceau d'IKM et de contexte, et l'étiquette du domaine, est précédé de sa
  longueur ; le format (§3) l'écrit sous la notation `HKDF_O`, et VWK, RWK,
  K_cat, K_wrap et K_exp y sont réécrites. `coffres.txt` réengendré par
  `obsidienne-vecteurs` ; `hkdf.txt` et `coffres-lus.txt` réengendrés hors
  du dépôt par le lecteur indépendant (OpenSSL, l'encadrement écrit en
  Python d'après la conception d'Onyx), qui rouvre les trois coffres :
  toutes les valeurs concordent. Le test des vecteurs HKDF passe par
  `hkdf_sha512` **et** par chaque fonction de `keys`.
- **Politique d'Argon2id** (format §2.3, `limits::KDF_POLICY`, Onyx
  `KdfPolicy::DEFAULT`) : au plus 256 Mio, quatre passes et quatre voies,
  en lecture (refus avant tout calcul : un en-tête hostile ne coûte plus
  1 Gio et 64 passes) comme en écriture (la création refuse ce que la
  lecture refuserait). Le réglage par défaut, 256 Mio, t = 3, p = 4, y tient.
  Test `kdf_policy_bounds_reading_and_creation` ; la cible de fuzzing
  `head_header` vérifie la politique dans son prédicat.
- `vault_uuid` et sel d'Argon2id tirés par `rng::fill_checked` d'Onyx
  (tests de santé de l'aléa) au lieu d'un tirage nu et d'un seul refus du
  tout nul.
- `check.sh` : contrôle « aucun C » positif, comme chez Onyx : aucune crate
  qui déclare `links`, scripts de construction en liste blanche
  (`cpufeatures` seul).
- Clés d'Onyx sur le tas, mémoire d'Argon2id effacée, pile morte mesurée
  vide dans les deux profils : rien à changer ici, Obsidienne en hérite.
- **Porte de qualité qui compte ses résultats** (défaut trouvé chez Géode :
  disque plein, porte « verte » avec une partie des tests Miri) : Miri,
  fuzzing et lecture des fichiers de travail passent dans `scripts/porte.sh`,
  le même que chez Onyx. Miri échoue si le nombre de tests verts n'est pas
  celui des tests listés, ou si la liste ne se lit pas ou est vide ; le
  fuzzing échoue si `--list` échoue ou ne donne rien, et attend chaque cible
  par son PID ; aucun fichier de travail n'est relu s'il n'est pas un
  fichier ordinaire d'au plus 1 Mio. Nouvelle étape `scripts/essai-porte.sh`
  (faux `cargo`, faux banc, écriture refusée par `chmod a-w`) : la porte
  d'avant laissait passer pour verts le disque plein, un résultat perdu, une
  liste vide ou illisible ; la nouvelle les refuse tous.
- Les nombres de vecteurs lus restent vérifiés par les tests eux-mêmes
  (huit cas HKDF, quatre Argon2id, trois coffres).
- README, format (§2.3, §3, §8), dépendances à jour.

## 0.2.1 — 2026-12-11 · « Le sceau d'Onyx »

La cryptographie du coffre vient désormais d'Onyx, son propre dépôt.

- La crate `onyx-crypto` quitte ce dépôt : elle a été extraite, avec son
  historique, dans [`silex-forge/onyx`](https://github.com/silex-forge/onyx)
  (Onyx 0.1.0, interface inchangée), la couche cryptographique commune de
  Silex (D29). L'historique d'Obsidienne n'est pas réécrit.
- Dépendance par révision git exacte : `onyx-crypto` est pris au commit
  `fe6d7abcabede04fbab117c0871641c6f4beefc3`, écrit dans le nouveau fichier
  `onyx.rev` ; une nouvelle étape de `check.sh` refuse tout désaccord entre
  `onyx.rev`, `Cargo.toml` et `Cargo.lock` (SHA complet exigé).
- Construction reproductible : `Cargo.lock` versionné, toute commande Cargo
  de `check.sh` en `--locked` ; les dépendances directes devenues inutiles
  (`argon2`, `chacha20poly1305`, `subtle`) quittent l'espace de travail, et
  les versions de l'arbre ne changent pas d'un octet.
- Format inchangé à l'octet : mêmes vecteurs (`hkdf.txt`, `argon2id.txt`,
  `coffres.txt`, `coffres-lus.txt`), mêmes coffres de test, tous retrouvés.
- Miri, mutations et construction sans `std` ne portent plus que sur
  `obsidienne-format` ; Onyx les fait dans son dépôt. `.cargo/config.toml`
  garde les moteurs portables de `poly1305` et `chacha20` pour
  `x86_64-unknown-none` : Cargo ne transmet pas ces options, et Onyx refuse
  de se construire sans elles.
- README (état, place d'Onyx dans Silex, marche à suivre pour changer de
  révision), conception (11.1, D29), format (§4, §9) et dépendances à jour.

## 0.2.0 — 2026-12-11 · « Le tranchant »

Jalon O.1 clos : format v1 et cryptographie du coffre, sur l'hôte.

- Une heure de fuzzing par cible, sans un plantage ni une violation de
  propriété (graine `0x6f6273696469656e`, binaire figé à 0.1.1, format
  inchangé depuis) : `head_header` 27,6 M de cas, `head_open` 24,3 M,
  `catalogue_decode` 89,5 M, `entry_open` 64,0 M, `text` 4,30 G, `origin`
  2,55 G.
- `cargo mutants` : 410 mutants au premier passage, 47 survivants tous tués en
  0.1.2 ; second passage 394 mutants, 2 survivants équivalents justifiés ;
  troisième passage ciblé après Onyx, les deux mêmes.
- Miri : 39 tests verts, un processus par test.
- Vérification croisée par vecteurs engendrés hors du dépôt (référence C
  d'Argon2, OpenSSL, lecteur indépendant des trois coffres) : verte.
- Mesures sur l'hôte : Argon2id 64 Mio en 618 ms (68 Mo), 256 Mio en 2,6 s
  (265 Mo) ; ouverture d'un coffre de 1 000 entrées en 10,2 ms (5,3 Mo), ses
  1 000 entrées en 27,7 ms.
- Section « Résultat » du plan O.1 : chaque critère de fin et sa preuve,
  écarts au plan. Nouvelle question Q15 (paramètres d'Argon2id par défaut à
  remesurer sur Silex). README : O.1 clos.
- Correctif : les allocateurs de mesure de `bornes_allocation` et
  `effacement` ne comptent plus que le fil qui mesure. Les autres tests,
  lancés en parallèle, faisaient échouer `catalogue_annonce_4_gio` environ
  une fois sur trois (constaté en préparant cette version). Dix passages
  verts d'affilée.

## 0.1.4 — 2026-12-11 · « Onyx »

Décision de l'utilisateur du 2026-12-11 : « Les bibli crypto serviront pour
tout le système » (conception D29).

- `obsidienne-crypto` devient `onyx-crypto`, la future couche cryptographique
  commune de Silex (**Onyx**), à extraire telle quelle après O.1 ; son
  interface ne sait plus rien du coffre. La hiérarchie de clés (`keys`, et les
  étiquettes `obsidienne.*.v1`) passe dans `obsidienne-format`.
- Nonce à usage unique par construction : `aead::Nonce` ne naît que de
  l'aléa, n'est ni `Copy` ni `Clone`, et `seal` le consomme ; ses octets se
  lisent avant, pour les données associées. Le réutiliser ne compile pas
  (test de documentation `compile_fail`), pas plus que cloner une `Key32`.
- Séparation de domaine obligatoire : `hkdf_sha512` prend un `Domain`
  (étiquette non vide, connue à la compilation) placé en tête de `info`,
  suivi d'au plus sept morceaux de contexte.
- Le format est octet pour octet inchangé : les trois coffres de test et
  `coffres-lus.txt` sont identiques. Seul le vecteur HKDF « sel vide », dont
  `info` était vide (inexprimable désormais), a été réengendré hors du dépôt
  avec l'étiquette `onyx.sel-vide.v1`.
- Nouveaux tests : `interface` (nonce tiré de la source, refus sans aléa,
  `Debug`, domaine en tête du contexte, domaine vide refusé), plafond des
  morceaux de contexte. Mutations relancées sur les fichiers touchés (`aead`,
  `kdf`, `keys`, `entry`, `head`) : 170 mutants, 122 tués, 46 non viables,
  les 2 mêmes équivalents survivants.

## 0.1.3 — 2026-12-11 · « Rien que du Rust »

Décision de l'utilisateur du 2026-12-11 : « bibli rust... pas de C ! » (D28).

- Aucun code C, aucune liaison FFI, aucune crate `*-sys`, ni `cc`, `cmake`,
  `bindgen` ou `pkg-config` dans l'arbre de dépendances, développement et
  construction compris : nouvelle étape de `check.sh` (`cargo tree` pour
  l'hôte et pour `x86_64-unknown-none`), qui échoue sinon. Constat : l'arbre
  construit n'en contient aucune ; `cpufeatures` ne tire `libc` que pour
  aarch64 et loongarch, cibles non construites.
- Vérification croisée **par vecteurs** : le lecteur Python indépendant, qui
  appelait OpenSSL à chaque `check.sh` et dans l'intégration continue, quitte
  le dépôt ; il a tourné une fois hors du dépôt (Python 3.14.10,
  `cryptography` 50.0.2 sur OpenSSL 4.1.0, référence C `argon2` 20190702) et
  ses sorties sont versées : `hkdf.txt`, `argon2id.txt` (outils et versions
  en tête de chaque fichier) et le nouveau `coffres-lus.txt` (VWK, VK,
  K_cat, K_wrap, chaque EK et chaque clair qu'il a dérivés des trois coffres
  de test). Un nouveau test Rust retrouve chacune de ces valeurs.
- L'intégration continue n'installe plus Python ni `cryptography`.
- Conception D28, README, format §4 et §9, Q1 et plan O.1 alignés.

## 0.1.2 — 2026-12-11 · « Aucun survivant »

Mutations du jalon O.1 : les 47 survivants de `cargo mutants` (410 mutants
sur `obsidienne-crypto` et `obsidienne-format`) tués par des tests, sauf deux
mutants équivalents justifiés.

- Plafonds du format éprouvés à la borne et à la borne + 1 : titre,
  identifiant, étiquettes, mot de passe, notes, champs, valeur, graine TOTP,
  4 096 entrées, clair d'une entrée (64 Kio) et du catalogue (4 Mio).
- Mémoire : la réservation des enregistrements suit ce que le reste du
  catalogue peut contenir, et un catalogue valide réserve exactement ses
  enregistrements, sans réallocation ; taille minimale d'un enregistrement
  écrite comme une constante documentée (152 octets).
- Effacement des textes de métadonnées à la libération prouvé (allocateur de
  test) ; `Debug` et `Display` des secrets et des erreurs vérifiés à
  l'identique.
- Noms des fichiers d'entrée, disposition de l'état anti-retour (48 octets)
  vérifiés octet pour octet.
- Mutants équivalents : `|` remplacé par `^` sur des drapeaux à bits
  disjoints (`head.rs`, deux occurrences), même valeur.

## 0.1.1 — 2026-12-11 · « Premier éclat »

Premier code du jalon O.1, sur l'hôte, et décisions du contrôleur versées.

- Décisions : clé de récupération facultative du coffre renforcé prévue dès
  le format v1 (Q11, nouvel emplacement d'enveloppe, drapeau `RECOVERY`,
  §5.1.1) ; écart d'audit des crates RustCrypto accepté et écrit dans le
  README (Q1 : versions épinglées exactement, vecteurs officiels,
  vérification croisée, audit exigé avant toute 1.0) ; aucune liste de mots
  embarquée, la liste est un paramètre du générateur de phrases (Q3) ;
  révocation de lecture unique inscrite comme exigence envers Basalte (Q13).
- Format : en-tête porté à 252 octets fixes (emplacement de récupération),
  enveloppes de VK liées à l'en-tête sans la génération (`W`) pour être
  recopiées d'une écriture à l'autre.
- Espace de travail Cargo (édition 2024, Rust 1.96.0), lints stricts
  (`unsafe` refusé, arithmétique, indexation, `unwrap` et conversions
  interdits hors tests), dépendances épinglées et listées dans
  `docs/dependencies.md`.
- `obsidienne-crypto` (`no_std`, sans `unsafe`) : XChaCha20-Poly1305,
  HKDF-SHA-512 à morceaux, Argon2id borné, SHA-256, comparaison à temps
  constant, clés effacées à la libération, balayage de la pile après chaque
  dérivation ; dérivations de VWK, RWK, K_cat, K_wrap et de la clé d'export.
  Vecteurs officiels : RFC 8439, brouillon XChaCha A.3.1, RFC 5869 (A.1 à
  A.3), RFC 9106.
- `obsidienne-format` (`no_std`, sans `unsafe`) : textes, identifiants
  d'application et origines canoniques, remplissage à 256 octets, catalogue,
  corps et fichiers d'entrée, en-tête ordinaire et renforcé avec
  récupération, anti-retour arrière ; l'encodeur redécode ce qu'il écrit ;
  décodage sous compteur de travail, longueurs bornées avant allocation.
  17 tests de règles (refus un par un, troncatures à chaque octet, liaisons
  d'une entrée à son coffre, son identifiant et sa version).
- `obsidienne-fuzz` (hôte) : fuzzing maison déterministe (générateur et
  mutations repris de Géode), six cibles à propriétés fortes (un fichier
  authentifié muté n'est accepté que s'il est intact ; tout décodage accepté
  se réencode octet pour octet ; textes et liens égaux à des prédicats de
  référence écrits autrement) ; trois coffres de test déterministes.
- Tests d'attaque V12 à V18 (retour arrière, fourche, entrée ancienne,
  chaque octet changé, troncatures, longueurs extrêmes, entrée échangée, clé
  déplacée, autre coffre, corps substitué, paramètres d'Argon2id de 4 Gio),
  aucun clair dans les octets écrits ; mémoire bornée sous un allocateur qui
  compte ; 2 × 10 000 allers-retours à graine fixe.
- Effacement mesuré (Q9, fermée) : la crate `hkdf` nue laisse cinq copies de
  la clé dérivée dans la pile morte, la dérivation d'Obsidienne aucune ; les
  blocs libérés des types secrets sont à zéro.
- Vérification croisée : `tests/vecteurs/independant.py`, lecteur Python
  écrit d'après la spécification seule (HChaCha20 recalculé et validé contre
  le brouillon, OpenSSL par `cryptography`), ouvre les trois coffres de test ;
  vecteurs HKDF d'OpenSSL et Argon2id de la référence C retrouvés par
  Obsidienne ; coffres de test figés octet pour octet.
- Défaut trouvé : rustc 1.96.0 plante (SIGILL) en compilant le moteur AVX2 de
  `poly1305` pour `x86_64-unknown-none` ; moteurs portables forcés sur cette
  cible (`.cargo/config.toml`).
- `check.sh` et intégration continue complets (documents, fmt, clippy,
  tests, documentation, construction `x86_64-unknown-none`, vérification
  croisée, fuzzing court, Miri par crate).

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
