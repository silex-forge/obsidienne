# Obsidienne — conception

Version du document : 0.1.0 (2026-12-11). État : conception tranchée par le
contrôleur de Silex le 2026-12-11 ; **aucun code**. Le format du coffre est
spécifié dans [`format.md`](format.md), les points non tranchés sont dans
[`questions-ouvertes.md`](questions-ouvertes.md), les jalons dans
[`../plans/`](../plans/00-decoupage-et-regles.md).

Obsidienne est le **coffre de mots de passe du système Silex** : le service
`vaultd`, le format du coffre, sa cryptographie, le générateur de mots de
passe, l'import et l'export, puis le remplissage pour les applications, l'agent
SSH et plus tard les clés d'accès. L'obsidienne est un verre volcanique noir et
**opaque**, au tranchant le plus fin : on y voit son reflet, jamais à travers.
C'est ce que fait le coffre : une application voit sa demande aboutir, jamais
le contenu du coffre.

Priorités, dans l'ordre (celles de Silex) : **sécurité, performance, légèreté,
qualité, stabilité, beauté**. Quand deux s'opposent, la première l'emporte et
la décision le dit.

Références internes, dans le dépôt Silex (<https://github.com/silex-forge/silex>) :
conception d'ensemble (`docs/design/2026-12-07-silex-os-design.md`, **[OS]**),
étape 3 fichiers et terminal (**[É3]**), étape 6 bureau (**[É6]**), étape 7
réseau (**[É7]**), comptes et connexion (`docs/design/comptes-et-connexion.md`,
**[CPT]**), tout en espace utilisateur (`docs/design/tout-en-espace-utilisateur.md`,
**[P1]**) ; dans Géode, `docs/design/conception.md` (**[GÉ]**) ; dans Ardoise,
`docs/design/conception.md` (**[AR]**). Sources externes en fin de document
(**[S1]** à **[S16]**) ; ce qui n'en a pas est marqué « non sourcé ».

Chaque décision suit la même forme : **décision**, *raison*, *écarté*, *coût si
l'on se trompe*. Elles sont numérotées **D1** à **D27**. Les attaques sont
numérotées **V1** à **V22**, les interfaces attendues des autres projets **X1**
à **X14**.

---

## 0. Principe en trois lignes, et sa limite

1. **Aucune application ne lit le coffre.** Elle demande un *remplissage* ; le
   système demande à l'utilisateur, sur une surface que seule la couche système
   peut dessiner (chemin de confiance) ; l'application ne reçoit **que** le
   secret accordé, **une** fois, pour **son** identité ou l'origine du site.
2. **Un seul processus détient les clés** du coffre d'un utilisateur :
   `vaultd`, sans réseau, sans écran, sans fichiers hors de son domaine.
3. **Cryptographie connue, implantations publiques, jamais maison** ; tout est
   chiffré, y compris les adresses des sites et les titres.

**Limite assumée, dite dès le départ.** Une application à qui l'on remplit un
mot de passe **connaît** ce mot de passe : elle doit l'envoyer au site. Le
coffre protège **les autres** secrets, rend l'hameçonnage par identité
impossible, et rend chaque remise visible et consentie ; il ne protège pas un
secret de l'application à qui l'utilisateur l'a donné.

## 1. Modèle de menace

### 1.1 Biens à protéger

- **Les secrets** : mots de passe, notes sécurisées, graines TOTP, clés SSH
  (étape 7), plus tard clés d'accès.
- **Les métadonnées** : sites, identifiants, titres, étiquettes, dates. Elles
  racontent la vie de l'utilisateur ; LastPass a perdu des coffres dont les
  adresses étaient en clair [S10].
- **L'intégrité** : un secret ne doit être ni remplacé, ni déplacé d'une entrée
  à l'autre, ni ressuscité dans une version ancienne.
- **La disponibilité** : une coupure de courant ne perd pas le coffre ; une
  entrée hostile (fichier, import) ne fait pas tomber `vaultd`.

### 1.2 Ce que Silex garantit déjà (hors du coffre)

Le noyau Basalte et les services de confiance de Silex (compositeur, console,
`accountd`, `fs`, `permd`) sont la **base de confiance** : s'ils sont
compromis, le coffre l'est ([P1] §2.2). Les applications sont confinées, ne
tiennent que les capacités qu'on leur a remises, et portent une **identité
infalsifiable** (id Géode, [GÉ] §0 ; identité = (utilisateur, application),
[CPT] §1). Le mot de passe de session ne se tape que sur le **chemin de
confiance** (séquence `Ctrl+Alt+Suppr`, décision U2 de [CPT]).

### 1.3 Attaques, défenses et preuves

Chaque ligne nomme la défense **et le test qui la prouvera**, avec son jalon.
Un test d'attaque est un vecteur fabriqué et le **refus exact** attendu
(variante d'erreur, jamais « une erreur quelconque »), rangé dans
`tests/attaques/` sous le nom de l'attaque.

| # | Attaquant ou attaque | Défense | Test qui la prouvera | Reste |
|---|---|---|---|---|
| V1 | **Application malveillante confinée** | aucune capacité vers `vaultd` ; seule ressource : `vault:fill` (demande de remplissage, accordée par `permd`) ; demande refusée sans geste récent de l'utilisateur (série d'événement, [É6] 5.6) | O.5 : scénario `vault-no-gesture` (demande sans geste : `Declined`) ; O.2 : `attaque_v1_demande_sans_ticket` (moteur : aucune remise sans ticket de consentement valide) | elle peut **demander** : l'utilisateur voit son identité et refuse |
| V2 | **Application compromise qui demande un secret** | secret **lié** à une identité (id Géode) ou à une origine web (D3, D5) ; la fenêtre de consentement affiche l'identité ; une application n'obtient jamais un secret lié à une autre | O.2 : `attaque_v2_identite_etrangere` (candidats vides, remise refusée `NotBound`) ; O.5 : scénario `vault-fill` | elle obtient les secrets **qui lui sont liés** quand l'utilisateur accepte |
| V3 | **Capture d'écran** | surfaces du coffre dans la couche système, **exclues de la capture** ; mot de passe masqué ; « révéler » = appui maintenu et réauthentification | O.5 : scénario `vault-capture` (capture : surface absente) | une photo de l'écran |
| V4 | **Presse-papiers** | **coupé par défaut** pour les secrets (D17) ; si activé : entrée **sensible** (jamais livrée à `clipboard-read`, ni aperçu ni historique), un seul collage, effacée après 30 s | O.2 : `politique_presse_papiers_coupe_par_defaut` ; O.5 : scénario `vault-clipboard` (second collage vide, effacement à 30 s sur horloge simulée) | l'application qui colle la reçoit |
| V5 | **Enregistreur de frappe** | seuls la console et le compositeur voient les frappes ([É3] §17.1, [É6] §9.2) ; le remplissage ne passe pas par le clavier | O.5 : scénario `vault-fill` (aucun événement clavier émis pendant le remplissage) | compositeur compromis : base de confiance |
| V6 | **Faux dialogue du coffre** (hameçonnage local) | le coffre ne demande **jamais** de mot de passe dans une fenêtre d'application ; toute réauthentification passe par le chemin de confiance (SAS) ; repère personnel de [CPT] §8 | O.4 : scénario `vault-reauth-sas` (une application qui imite l'invite ne reçoit pas la séquence) | un utilisateur qui tape son mot de passe sans SAS |
| V7 | **Hameçonnage web** (faux site) | liaison à l'**origine exacte** (schéma, hôte, port) ; aucune correspondance approximative par défaut ; avertissement pour un sous-domaine | O.2 : `attaque_v7_origine_voisine` (`https://exemple.org.evil.test`, `http://exemple.org`, `https://exemple.org:8443` : aucun candidat) | le **navigateur** déclare l'origine : un navigateur compromis peut mentir ; les clés d'accès (D23) règlent l'hameçonnage pour de bon |
| V8 | **Vol du disque** | coffre chiffré sous une clé tirée d'`UMK` ([CPT] §7), dans un domaine Ardoise lui-même chiffré (3.9) : deux couches ; coffre renforcé (D8) en option | O.1 : `vecteurs_aucun_clair` (aucune chaîne connue — titre, adresse, identifiant, mot de passe des vecteurs — ne paraît dans les octets du coffre) | mot de passe de session faible ; plus tard TPM (O.7) |
| V9 | **Mémoire résiduelle** (CVE-2023-32784 : le mot de passe maître de KeePass se relit dans un vidage mémoire [S1]) | jamais de chaîne par frappe ; saisie dans un tampon fixe du chemin de confiance, mis à zéro ; une entrée n'est déchiffrée que le temps de la remise ; types secrets effacés à la libération (D13) ; pas de vidage mémoire de `vaultd` (X7) | O.1 : `secret_efface_a_la_liberation` (Miri, lecture de la zone après `drop` par un allocateur de test qui garde les blocs) ; O.2 : `verrou_efface_les_cles` | attaque à froid sur la mémoire : hors champ ; copies laissées par une crate tierce (Q9) |
| V10 | **Attaquant devant la session ouverte** | remplir exige un geste dans la couche système ; **révéler, copier, exporter, supprimer, lier, changer les réglages** exigent une **réauthentification** (D7) ; clés effacées au verrouillage d'écran et à l'inactivité (D6) | O.2 : `attaque_v10_reveler_sans_reauth` (`ReauthRequired`), `inactivite_verrouille` (horloge simulée) | il peut remplir ce qui est lié aux applications ouvertes pendant qu'il est là |
| V11 | **Sauvegarde ou export volés** | export **chiffré** seulement par défaut, sous une phrase d'export à Argon2id renforcé (D20) | O.2 : `export_sans_clair` et vecteurs d'export | phrase faible |
| V12 | **Retour arrière** (rendre un ancien coffre : ancien mot de passe, entrée effacée) | génération du coffre et empreinte de `head` gardées **hors du fichier**, chez `accountd` (D15) | O.1 : `attaque_v12_retour_arriere` (`Rollback`), `attaque_v12_fourche` (même génération, autre empreinte : `Forked`) | qui restaure **tout** le disque (comptes compris) : seulement le TPM (O.7) |
| V13 | **Service `fs` compromis** | ne voit que du chiffré par `vaultd` (seconde couche) ; toute modification est détectée | O.1 : `attaque_v13_octet_change` (chaque octet de `head` et d'une entrée changé à tour de rôle : refus) | déni de service |
| V14 | **`vaultd` compromis** | il voit tout le coffre **d'un** utilisateur : un processus par session, aucun réseau, analyseurs d'import dans un processus sans capacité (`vault-parse`) | O.4 : scénario `vault-import-fuzz` (`vault-parse` meurt, `vaultd` continue) | c'est la base de confiance du coffre : petit, relu, fuzzé |
| V15 | **Fichier du coffre hostile** (écrit par un `fs` compromis ou un disque modifié) | décodage strict : bornes avant allocation, compteur de travail, jamais de panique (D14) ; authentification **avant** toute interprétation du clair | O.1 : fuzzing `head_decode`, `entry_decode`, `catalogue_decode` ; `bornes_allocation` (longueur annoncée de 4 Gio dans 200 octets : refus sans allouer) | — |
| V16 | **Chiffré déplacé** (un champ, une entrée ou une clé d'entrée recopiés ailleurs) | données associées qui lient chaque chiffré à `(coffre, entrée, version, rôle)` (D11) | O.1 : `attaque_v16_entree_echangee`, `attaque_v16_cle_deplacee` (`Authentication`) | — |
| V17 | **Chiffré à double sens** (un chiffré valable sous deux clés : l'AEAD retenu n'engage pas la clé) | l'empreinte SHA-256 de chaque fichier d'entrée est rangée dans le catalogue authentifié (D11) | O.1 : `attaque_v17_corps_substitue` (corps valide d'un autre coffre de test : `DigestMismatch`) | — |
| V18 | **Déni de service par paramètres** (Argon2id à 4 Gio, catalogue géant) | paramètres bornés **avant** tout calcul, plafonds nommés (format §2.3) | O.1 : `attaque_v18_parametres_argon2` (`KdfParams` à la borne + 1) | — |
| V19 | **Coupure de courant pendant l'écriture** | fichiers d'entrée immuables, puis `head` écrit à part et mis en place par `rename` remplaçant (D16) | O.2 : `coupure_a_chaque_ecriture` (stockage simulé coupé après chaque opération : l'ancienne génération ou la nouvelle, jamais un mélange) | — |
| V20 | **Générateur biaisé** | tirage uniforme **par rejet**, aléa fourni par le système (D19, D25) | O.2 : `generateur_uniforme` (χ² sur 10⁶ tirages à graine fixe), `rejet_sans_modulo` | aléa du système faible : `accountd` refuse déjà de créer une clé sans entropie matérielle ([CPT] §6.5) |
| V21 | **Import hostile** (KDBX, JSON, CSV fabriqués) | analyse dans `vault-parse`, sans capacité ; bornes ; aucun déclencheur, script ni réglage importé (contre la classe de CVE-2023-24055, non vérifié) | O.3 : fuzzing de chaque analyseur, `attaque_v21_declencheur_ignore` | — |
| V22 | **Essais en ligne** de la phrase du coffre renforcé ou de la réauthentification | réauthentification déléguée à `accountd` (limitation des essais de [CPT] §6.2) ; phrase renforcée soumise au même barème dans `vaultd` | O.2 : `delais_phrase_renforcee` (horloge simulée : 5ᵉ échec → 30 s) | — |

Les comparaisons de valeurs secrètes (étiquettes, empreintes, tickets) se font
à temps constant (`subtle`, D10) ; un oracle de temps n'est pas une ligne à
part du tableau parce que l'AEAD vérifie lui-même son étiquette à temps
constant.

### 1.4 Non-objectifs

- **Synchronisation en ligne** entre machines : aucun serveur. C'est la surface
  qui a perdu LastPass [S10], et YAGNI. Copier le dossier du coffre suffit à le
  sauvegarder (tout y est chiffré).
- **Partage entre utilisateurs** : plus tard, par clés publiques ; le format
  le permet (clé par entrée, D9).
- **Extension pour un navigateur tiers** : Silex ne prévoit pas de navigateur.
- **Protection contre la base de confiance** (noyau, compositeur, `accountd`).

### 1.5 Anti-objectifs (ce serait un échec même si ça marche)

- **Remplissage automatique sans geste** : Silver et al. montrent qu'un
  remplissage automatique permet à un attaquant du réseau d'extraire des mots
  de passe sans interaction [S2].
- **Une API qui rend le coffre lisible** à une application, même « de
  confiance », même pour une recherche : la recherche se fait dans la couche
  système.
- **Une cryptographie écrite dans Obsidienne.**
- **Un « mot de passe maître » tapé dans une fenêtre d'application.**

## 2. État de l'art et ce que l'on en retient

| Produit | Idée reprise | Faiblesse connue | Source |
|---|---|---|---|
| KeePassXC / KDBX 4 | Argon2 réglable, en-tête authentifié, blocs authentifiés, ChaCha20 | un seul fichier, tout déchiffré en mémoire ; CVE-2023-32784 (KeePass 2.x) ; déclencheurs d'export configurables (CVE-2023-24055, non vérifié ici) | [S3], [S1] |
| Bitwarden | chiffrement de bout en bout ; Argon2id disponible | anciens comptes en PBKDF2 ; AES-CBC + HMAC (composition, pas d'AEAD natif) | [S4] |
| 1Password | **clé secrète** de 128 bits créée sur l'appareil, mêlée au mot de passe : un vol du serveur ne suffit pas | dépend d'un service en ligne | [S5] |
| pass | un fichier chiffré par entrée, historique git | **le nom du fichier est le nom du site** : métadonnées en clair | [S6] |
| Trousseau d'Apple | clé par ligne pour le secret, clé de table pour les métadonnées, AES-256-GCM ; classes de protection ; groupes d'accès par développeur | clé des métadonnées gardée par le processeur d'application pour la recherche | [S7] |
| Secret Service / GNOME Keyring | une API système commune | **assumé** : ne protège pas d'un attaquant actif dans la même session ; isoler deux applications d'un même bureau serait du « théâtre » sans un bureau durci | [S8], [S9] |
| LastPass (incident de 2022) | — | coffres volés avec **adresses des sites en clair**, attaque hors ligne ensuite | [S10] |

Ce que Silex a et que GNOME n'avait pas : des applications **confinées** à
**identité infalsifiable**, un compositeur qui arbitre entrées, presse-papiers
et capture, et un chemin de confiance. Le reproche de [S9] tombe : ici, isoler
les applications d'une même session n'est pas du théâtre.

## 3. Architecture

```
             couche système (compositeur, [É6] §5.4)
   ┌──────────────────────────────────────────────────┐
   │  vault-ui (system-ui, lancé par sessiond)          │  ← seul à afficher un secret
   └──────▲───────────────────────────────┬────────────┘
          │ demande de consentement       │ choix + geste (série)
   app ──FillRequest──▶ compositeur ───▶ vaultd ──(secret, une fois)──▶ compositeur ──▶ app (surface au focus)
                                            │
                    accountd ──VSK (connexion, déverrouillage)──▶ vaultd
                    accountd ◀──(génération, empreinte)── vaultd
                                            │
                              fs : domaine du coffre (Ardoise, chiffré)
                    vault-parse (aucune capacité) ◀── imports hostiles
```

### D1 — Aucune application ne lit le coffre

**Décision** : il n'existe aucune interface par laquelle une application lit,
liste ou cherche dans le coffre. Elle demande un remplissage ; l'utilisateur
choisit dans la couche système ; seul le secret choisi part.
*Raison* : c'est la seule forme qui protège les secrets d'une application
compromise (V1, V2) ; une API « lire si autorisé » finit toujours autorisée.
*Écarté* : API à la Secret Service [S8] (toute application de la session lit
tout) ; accès par jeton accordé une fois (le jeton survit à l'intention).
*Coût si l'on se trompe* : des applications qui veulent gérer leurs propres
secrets (un client de courrier qui stocke son jeton) ; réponse : elles gardent
leurs jetons dans leur `data`, chiffré par Ardoise ; le coffre est pour ce que
l'utilisateur tape.

### D2 — `vaultd`, un par session, confiné

**Décision** : `vaultd` est un service système (bac SV de [P1]), un processus
par session ouverte, enfant de `sessiond`. Il détient son domaine Ardoise, un
`Endpoint` vers le compositeur (étiquette « coffre »), un vers `vault-ui`
(étiquette « gestion »), un vers `vault-parse`, un vers `accountd` (étiquette
« coffre » : VSK, génération, réauthentification). **Jamais** : réseau, écran,
entrées, autre fichier, `permd` en écriture, capacité de lancement.
*Raison* : il est la base de confiance du coffre (V14) : le plus petit
possible, sans rien qui lui permette de faire fuir.
*Écarté* : coffre dans `accountd` (modèle de menace et analyseurs hostiles
n'ont rien à faire près des comptes) ; un `vaultd` pour tous les utilisateurs
(une faille donnerait tous les coffres).
*Coût si l'on se trompe* : un processus de plus par session (< 2 Mio au repos,
non mesuré) ; réversible.

| Processus | Détient | Ne détient **jamais** |
|---|---|---|
| `vaultd` | son domaine ; les `Endpoint` ci-dessus | réseau, écran, entrées, tout autre fichier |
| `vault-ui` | surface de la couche système, marquée **non capturable** | les clés ; il ne reçoit un secret à afficher qu'après réauthentification |
| `vault-parse` | deux `Memory` (entrée, sortie) | tout le reste |
| compositeur | déjà de confiance : focus, identité des surfaces, série des gestes | les clés |
| application | ressource `vault:fill` déclarée au manifeste, accordée par `permd` | tout accès direct à `vaultd` |

### D3 — Remise unique, liée à une identité ou à une origine

**Décision** : chaque entrée porte une liste de **liens** : `App(id Géode)` et
`Web(origine exacte)`. Une demande ne voit que les entrées liées à l'identité
de la surface au focus (et, pour une application déclarée `browser` dans son
manifeste, à l'origine qu'elle annonce). Le secret part dans un `OneShot` :
une `Memory` scellée lisible une fois, détruite par `vaultd` après lecture ou
au bout de 5 s. Lier une entrée à une nouvelle application est une action de
gestion dans `vault-ui`, jamais depuis l'application.
*Raison* : V2, V7 ; l'identité est donnée par le compositeur, pas déclarée par
l'application.
*Écarté* : correspondance par nom de fenêtre ou par titre (falsifiable).
*Coût si l'on se trompe* : une application renommée (nouvel id Géode) perd ses
liens ; Géode garde l'id à travers les mises à jour ([GÉ]), le cas est rare.

Une identité `local.<SHA-256>` (application installée hors dépôt) est
**refusée par défaut** comme cible de lien : son empreinte change à chaque
reconstruction, et rien ne l'atteste.

### D4 — Le compositeur au milieu

**Décision** : `FillRequest` passe par le compositeur, qui seul sait quelle
surface a le focus, à quelle identité elle appartient, et porte la preuve du
geste (série d'événement de moins de 2 s, [É6] 5.7). Il remet à `vaultd` un
`ConsentTicket` lié à `(surface, identité, entrée, série)`, à usage unique,
valable 30 s.
*Raison* : l'application ne peut mentir ni sur son identité ni sur le geste.
*Écarté* : demande directe de l'application à `vaultd` (`vaultd` ne saurait pas
qui a le focus) ; consentement dessiné par l'application (V6).
*Coût si l'on se trompe* : le compositeur grossit de quelques messages ; il est
déjà de confiance.

### D5 — Origines web exactes

**Décision** : une origine est le triplet (schéma, hôte normalisé en minuscules
et en A-label IDNA, port explicite ou implicite) ; deux origines se lient si et
seulement si les triplets sont égaux. Un sous-domaine n'est proposé qu'avec un
avertissement, jamais par défaut. `http` n'est lié que si l'utilisateur l'a
explicitement choisi.
*Raison* : V7 ; la correspondance « par domaine enregistrable » demande une
liste de suffixes publics, et ses erreurs sont des hameçonnages.
*Écarté* : correspondance par domaine, par expression régulière.
*Coût si l'on se trompe* : un site sur deux hôtes demande deux liens ; c'est
une gêne, pas une faille.

### 3.1 Protocole de remplissage (`silex-proto-fill` 1.0, proposé)

Signatures indicatives ; elles seront figées avec le compositeur à O.5.

```rust
/// Côté application (bibliothèque cliente, via le compositeur).
pub struct FillRequest {
    pub surface: SurfaceId,        // doit avoir le focus
    pub serial: InputSerial,       // geste récent (< 2 s)
    pub fields: FieldSet,          // Username | Password | Totp
    pub origin: Option<WebOrigin>, // seulement pour un navigateur ; affichée telle quelle
}
pub enum FillOutcome { Filled(OneShot<SecretBundle>), Declined, NoMatch, Locked }

/// Compositeur → vaultd (étiquette « coffre »).
pub trait VaultFill {
    fn candidates(&self, who: AppIdentity, origin: Option<&WebOrigin>) -> Result<CandidateList, VaultError>; // titres et identifiants seulement
    fn release(&self, ticket: ConsentTicket, entry: EntryId, fields: FieldSet) -> Result<OneShot<SecretBundle>, VaultError>;
}

/// vault-ui → vaultd (étiquette « gestion ») ; chaque appel sensible exige un ticket de réauthentification.
pub trait VaultManage {
    fn list(&self, filter: &Query, out: Memory) -> Result<u32, VaultError>;
    fn reveal(&self, auth: ReauthTicket, entry: EntryId, out: Memory) -> Result<(), VaultError>;
    fn upsert(&self, entry: EntryDraft) -> Result<EntryId, VaultError>;
    fn delete(&self, auth: ReauthTicket, entry: EntryId) -> Result<(), VaultError>;
    fn generate(&self, policy: &GenPolicy, out: Memory) -> Result<EntropyBits, VaultError>;
    fn export(&self, auth: ReauthTicket, passphrase: Memory, out: FileCap) -> Result<(), VaultError>;
    fn import(&self, src: FileCap, format: ImportFormat) -> Result<ImportReport, VaultError>;
    fn lock(&self);
}
```

`candidates` ne renvoie que ce que la fenêtre de consentement affiche (titre,
identifiant) et seulement au compositeur, qui le transmet à `vault-ui` : jamais
à l'application.

## 4. Ouverture, verrouillage, réauthentification

### D6 — Le coffre s'ouvre avec la session, se ferme avec l'écran

**Décision** : à l'ouverture de session et à chaque déverrouillage d'écran,
`accountd` (qui vient de vérifier le mot de passe) remet à `vaultd` la clé de
service du coffre **VSK** (X1), puis l'oublie. `vaultd` en tire la clé du
coffre, ouvre le catalogue, et **efface VSK, VK et toute clé dérivée au
verrouillage d'écran**, à la fermeture de session et après une inactivité du
coffre (5 min sans demande par défaut, réglable).
*Raison* : un seul mot de passe à retenir (celui de la session, déjà long :
15 caractères, [CPT] U3) ; et l'écran verrouillé ne laisse pas de coffre ouvert
derrière lui. C'est plus strict que `fs`, qui garde ses clés au verrouillage
([CPT] §7) : les applications continuent, le coffre non.
*Écarté* : mot de passe maître distinct pour tous (un second mot de passe à
retenir, souvent plus faible, et tapé plus souvent) — offert en option (D8).
*Coût si l'on se trompe* : quelqu'un devant la session ouverte peut **remplir**
(pas révéler, pas exporter) — V10 ; l'option D8 existe pour qui le refuse.

### D7 — Réauthentification pour toute action qui expose

**Décision** : révéler, copier, exporter, supprimer, lier une entrée à une
application, désactiver le coffre renforcé ou changer un réglage de sécurité
exigent un `ReauthTicket` : mot de passe de session tapé sur le chemin de
confiance, vérifié par `accountd`, lié à l'action, à usage unique, 30 s (X3).
Remplir n'en exige pas (le geste et le consentement suffisent).
*Raison* : V10 ; ce qui fait sortir un secret de la remise contrôlée exige la
preuve que c'est l'utilisateur.
*Écarté* : réauthentification à chaque remplissage (l'utilisateur apprendrait à
taper son mot de passe sans regarder : pire pour V6) ; fenêtre de grâce de
plusieurs minutes (Q5).
*Coût si l'on se trompe* : de la friction ; la fenêtre de grâce peut être
ajoutée sans toucher au format.

### D8 — Coffre renforcé, facultatif

**Décision** : un coffre peut être **renforcé** : sa clé d'enveloppe mêle VSK à
`Argon2id(phrase propre)` (256 Mio, t = 3, p = 4 par défaut). L'ouvrir demande
la phrase sur le chemin de confiance, en plus de la session. Le drapeau et les
paramètres sont dans l'en-tête authentifié.
*Raison* : deux secrets, à la manière de la clé secrète de 1Password [S5] ;
pour qui craint la session ouverte ou un mot de passe de session vu.
*Écarté* : renforcement obligatoire (D6).
*Coût si l'on se trompe* : une phrase oubliée **perd le coffre** — la clé de
récupération des comptes ([CPT] §12) ne rouvre que VSK. D'où (Q11, tranchée le
2026-12-11) une **clé de récupération du coffre**, facultative, proposée à
l'activation : 32 octets aléatoires montrés une fois, qui ouvrent avec VSK une
seconde enveloppe de VK ([`format.md`](format.md) §5.1.1). Sans elle, la phrase
oubliée perd le coffre, et l'interface le dit.

### 4.1 Automate du coffre (O.2)

```
           ouvrir(VSK [, phrase])                   remplir / gérer
 Verrouillé ─────────────────────▶ Ouvert ───────────────────────────▶ Ouvert
     ▲                               │
     └──── verrouiller | inactivité | écran verrouillé | fin de session
```

Tout appel sur un coffre verrouillé rend `Locked` sans effet de bord ; un
ticket expiré, réemployé ou lié à une autre action rend `ReauthRequired` ou
`BadTicket`.

## 5. Cryptographie

### D9 — Hiérarchie de clés

```
UMK (Silex, ouverte par accountd à la connexion, [CPT] §7)
 └─ VSK = HKDF-SHA-512(UMK, « silex.service-key.v1 » ‖ « org.silex.vault » ‖ uid)   ← calculée par accountd (X1)
     └─ VWK = HKDF-SHA-512(sel = vault_uuid, VSK [‖ Argon2id(phrase)], « obsidienne.vwk.v1 » ‖ drapeaux)
         └─ enveloppe ─▶ VK (256 bits aléatoires, propre au coffre)
               ├─ K_cat  = HKDF-Expand(VK, « obsidienne.catalogue.v1 »)  → chiffre le catalogue (titres, liens, étiquettes, dates)
               └─ K_wrap = HKDF-Expand(VK, « obsidienne.entry-key.v1 ») → enveloppe EK_i
                     └─ EK_i (256 bits aléatoires, une par entrée et par version) → chiffre le corps de l'entrée i
```

**Décision** : cette hiérarchie, exacte au format près dans
[`format.md`](format.md) §3.
*Raison* : une clé maîtresse jamais employée directement (patron de fscrypt v2,
[CPT] §7) ; changer le mot de passe de session ne touche rien (UMK ne change
pas) ; activer le coffre renforcé ou changer sa phrase ne réenveloppe que VK ;
une clé par entrée : une entrée n'est déchiffrée que pour être remise, et une
entrée pourra être partagée seule (§1.4) ; clé du catalogue séparée de la clé
des secrets, comme le trousseau d'Apple [S7] — et c'est K_wrap qui ira dans le
TPM (O.7), pas les métadonnées.
*Écarté* : EK dérivées par HKDF de `(VK, id)` (pas de partage par entrée
possible, et une fuite de VK donnerait toutes les entrées sans rien de plus) ;
un seul chiffrement du coffre entier (tout déchiffré en mémoire, la faiblesse
de KDBX).
*Coût si l'on se trompe* : 72 octets de plus par entrée dans le catalogue.

### D10 — Primitives, et leur état d'audit

**Décision** : quatre primitives et deux utilitaires, par des crates
RustCrypto (MIT OR Apache-2.0) et `subtle` de dalek-cryptography
(BSD-3-Clause), aucun écrit dans Obsidienne :

| Usage | Primitive | Crate | État d'audit, vérifié le 2026-12-11 |
|---|---|---|---|
| chiffrement authentifié | XChaCha20-Poly1305 (nonce de 192 bits) | `chacha20poly1305` 0.11 | **audité** par NCC Group en février 2020 (financé par MobileCoin), « sans constat important » ; l'audit portait sur la série 0.3, le code a été largement remanié depuis : l'audit ne couvre **pas** la version employée |
| dérivation de clés | HKDF-SHA-512 (RFC 5869) | `hkdf` 0.13, `sha2` | **aucun audit connu** ; défaut ouvert : copie d'un bloc de sortie laissée sur la pile (Q9) |
| dérivation depuis une phrase | Argon2id v0x13 (RFC 9106) | `argon2` 0.6 | **jamais audité**, dit par un mainteneur le 2026-10-18 |
| empreinte | SHA-256 | `sha2` 0.11 | aucun audit connu (même constat que Géode) |
| effacement | — | `zeroize` 1.x | aucun audit connu ; contient l'`unsafe` (écritures volatiles) qu'Obsidienne s'interdit |
| comparaisons à temps constant | — | `subtle` 2.6 | aucun audit propre connu ; « au mieux », dit sa documentation |

Le détail, les sources et les compensations sont dans [`format.md`](format.md)
§4. **La règle « uniquement des primitives auditées » n'est tenue entièrement
que pour l'AEAD, et encore sur une version ancienne.** Les autres sont des
primitives standardisées, aux implantations publiques et très employées, mais
non auditées. Obsidienne les retient **à titre d'écart assumé**, compensé par :
les vecteurs officiels (RFC 9106, RFC 5869, RFC 8439 et le brouillon
XChaCha20 de l'IRTF), une vérification croisée contre des implantations
indépendantes (référence C d'Argon2, OpenSSL par la bibliothèque Python
`cryptography`) figée en vecteurs engendrés hors du dépôt (D28), et la surface la plus étroite possible
(chaque crate derrière un seul module). **Écart accepté le 2026-12-11** (Q1),
crates épinglées exactement, **audit exigé avant toute 1.0**.
*Raison* : rien de mieux n'existe en Rust `no_std` ; les implantations
auditées d'Argon2id (libsodium, la référence C) sont en C et feraient entrer de
l'`unsafe` et une chaîne de construction C dans `vaultd`.
*Écarté* : `ring` et `aws-lc-rs` (pas d'Argon2id, pas de `no_std`, C et
assembleur) ; libsodium par FFI ; écrire une primitive (anti-objectif).
*Coût si l'on se trompe* : un défaut dans `argon2` affaiblirait le coffre
renforcé et l'export seuls (le coffre ordinaire ne dépend pas d'Argon2id :
c'est `accountd` qui l'emploie, avec la même crate) ; remplacer une crate ne
touche qu'un module.

Aucune autre dépendance tierce à l'exécution. Les tests, le fuzzing et les
mesures n'en ont aucune non plus (générateur pseudo-aléatoire maison à graine
fixe, comme Géode et Ardoise).

### D11 — Données associées et engagement

**Décision** : chaque chiffrement porte en données associées **tout ce qui le
situe** : l'en-tête entier pour VK et le catalogue ; `(vault_uuid, entry_id,
version)` et un rôle pour EK et pour le corps (format §3). Le catalogue range,
pour chaque entrée, l'**empreinte SHA-256** du fichier de l'entrée.
*Raison* : V16 (un chiffré recopié ailleurs ne s'ouvre pas) ; V17 :
XChaCha20-Poly1305 n'**engage** pas la clé (un chiffré peut s'ouvrir sous deux
clés choisies par qui les connaît) ; l'empreinte dans le catalogue authentifié
fixe les octets exacts de chaque entrée, quelle que soit la clé.
*Écarté* : un AEAD qui engage la clé (aucun n'est audité en Rust) ; un
étiquetage par HMAC en plus (redondant avec l'empreinte).
*Coût si l'on se trompe* : 32 octets par entrée.

### D12 — Tout est chiffré

**Décision** : en clair ne restent que l'**en-tête** (magique, version,
drapeaux, `vault_uuid`, génération, paramètres d'Argon2id, sel, nonces) et les
**tailles** des fichiers, arrondies : tout clair chiffré est complété de zéros
jusqu'au multiple de 256 octets supérieur. Les noms de fichiers sont des
nombres aléatoires.
*Raison* : V8, et la leçon de pass [S6] et de LastPass [S10] ; l'arrondi cache
la longueur exacte d'un mot de passe ou d'une note.
*Écarté* : un fichier unique de taille fixe (réécrit en entier à chaque
changement, et sa taille trahit quand même le nombre d'entrées dès qu'il
déborde).
*Coût si l'on se trompe* : le **nombre** d'entrées et la date de leurs
changements restent visibles à qui voit le dossier — c'est-à-dire, sous
Ardoise chiffré, au seul `fs` (Q2).

### D13 — Mémoire

**Décision** : tout secret vit dans un type qui l'efface à la libération
(`zeroize`) et n'implante ni `Debug` lisible, ni `Display`, ni `Clone`
implicite ; jamais de `String` pour un secret ; la saisie se fait dans un
tampon fixe (pas de chaîne qui grandit, contre V9) ; une entrée déchiffrée vit
le temps d'une remise. `vaultd` demande à Silex : pas de vidage mémoire pour un
service marqué `secret`, pas de pagination sur disque (X7).
*Raison* : V9.
*Écarté* : verrouillage des pages en mémoire (`mlock`) : Silex n'a pas de
pagination sur disque (à confirmer, X7).
*Coût si l'on se trompe* : des copies laissées par le compilateur ou une crate
tierce (Q9) ; la mesure, faite sur l'hôte hors Miri (la pile morte ne se
relit que sur la machine), ne trouve aucune copie après les dérivations
d'Obsidienne (V9).

## 6. Format et stockage

### D14 — Format canonique, décodage strict

**Décision** : le coffre est un dossier de fichiers binaires spécifiés à
l'octet dans [`format.md`](format.md) : versionnés, à **un seul encodage**
accepté par valeur (toute section inconnue refusée, comme Géode 0.3.0),
authentifiés **avant** interprétation, bornés avant allocation, décodés sous un
compteur de travail. Le décodeur ne panique jamais (fuzzing, lints
`unwrap_used`, `indexing_slicing`, `arithmetic_side_effects` en erreur).
*Raison* : V13, V15, V18 ; un seul encodage rend l'empreinte d'une valeur bien
définie.
*Écarté* : un format texte (JSON) : plusieurs encodages par valeur, analyse
plus large.
*Coût si l'on se trompe* : une évolution du format demande une nouvelle
version et sa migration ; c'est voulu.

### D15 — Anti-retour arrière

**Décision** : `head` porte une **génération** qui croît à chaque écriture.
Après chaque écriture, `vaultd` range `(génération, SHA-256 de head)` chez
`accountd` (48 octets réservés dans l'enregistrement de compte, X2). À
l'ouverture : génération inférieure → `Rollback` ; égale avec une autre
empreinte → `Forked` ; supérieure → acceptée puis rangée (une coupure entre
l'écriture de `head` et la mise à jour d'`accountd` laisse `head` en avance).
*Raison* : V12 contre une application, un service ou un `fs` compromis.
*Écarté* : compteur dans le fichier seul (le fichier ancien porte son ancien
compteur).
*Coût si l'on se trompe* : qui restaure **tout** le disque, enregistrement de
compte compris, n'est pas arrêté : il faut un compteur monotone du TPM (O.7).

### D16 — Écriture atomique

**Décision** : un changement écrit d'abord les nouveaux fichiers d'entrée
(immuables, jamais réécrits), puis un `head` complet sous un nom temporaire,
mis en place par `rename` remplaçant (Ardoise, décision du 2026-12-11) ; les
fichiers d'entrée qu'aucun catalogue ne cite plus sont effacés **après**.
*Raison* : V19 : une coupure laisse l'ancienne génération ou la nouvelle.
*Écarté* : journal d'écriture propre au coffre (Ardoise le fait déjà).
*Coût si l'on se trompe* : des fichiers orphelins après une coupure, ramassés à
l'ouverture suivante.

### 6.1 Domaine

Domaine Ardoise propre au coffre (genre `data` de l'identité système
`org.silex.vault` pour l'uid, [CPT] §3), chiffré par `fs` sous la clé de domaine
de l'utilisateur (jalon 3.9 de Silex), quota de 64 Mio par défaut. Deux
couches : `fs` compromis ne lit rien ; disque volé : deux clés différentes,
mais un seul mot de passe (sauf coffre renforcé).

## 7. Presse-papiers, capture, interface

### D17 — Presse-papiers coupé par défaut

**Décision** : « copier » n'existe pas par défaut pour un secret. Activable par
l'utilisateur (réauthentification) ; l'entrée est alors **sensible** : jamais
livrée à `clipboard-read`, pas d'aperçu, pas d'historique, **un seul collage**,
effacée après 30 s (X10).
*Raison* : V4 ; le presse-papiers est lu par qui le veut sur la plupart des
systèmes.
*Écarté* : copie permise avec effacement seul (toute application qui lit le
presse-papiers dans les 30 s la reçoit).
*Coût si l'on se trompe* : de la gêne pour un site qui refuse le remplissage ;
c'est l'usage qui dira s'il faut l'activer plus tôt.

### D18 — Surfaces non capturables, texte masqué, accessibilité

**Décision** : `vault-ui` dessine dans la couche système, ses surfaces sont
**non capturables** (X9) ; un secret s'affiche par le composant Jaspe
`MaskedText` (jamais dans un cache de rendu partagé, X11) ; le lecteur d'écran
annonce « mot de passe, 20 caractères », jamais le contenu sauf demande après
« révéler » ; l'arbre d'accessibilité des surfaces système n'est pas exposé aux
applications. Textes dans les catalogues système `vault.*` ([É3] §14), jamais
en dur. Le sélecteur de remplissage (« Remplir pour **org.exemple.courrier** :
alice@… ? ») place le focus initial sur « Refuser », comme les invites de
Géode.
*Raison* : V3, V6.
*Coût si l'on se trompe* : une capture d'écran légitime (aide à distance) ne
montre pas le coffre ; c'est voulu.

## 8. Générateur

### D19 — Tirage uniforme, entropie calculée

**Décision** : mots de passe par défaut de **20 caractères parmi les 94
imprimables ASCII** (≈ 131 bits), politiques par site (longueur, classes,
exclusions) ; phrases de passe tirées de la **liste longue de l'EFF** (7 776
mots, ≈ 12,9 bits par mot) : 6 mots par défaut (≈ 77,5 bits), 7 pour une
phrase d'export (≈ 90,5 bits). Tirage **uniforme par rejet** (jamais de modulo
biaisé). L'interface affiche l'entropie en bits, **calculée** d'après la
politique, jamais estimée d'après le résultat.
*Raison* : V20 ; une estimation d'après le résultat récompense l'apparence.
*Écarté* : estimateurs à la zxcvbn pour les mots générés (utiles pour un mot de
passe choisi par l'utilisateur, plus tard peut-être).
*Coût si l'on se trompe* : aucun sur la sécurité ; une liste française reste à
trouver sous licence permissive (Q3).

## 9. Import et export

### D20 — Export chiffré, import confiné

**Décision** : l'**export** est un fichier unique au format d'export
d'Obsidienne ([`format.md`](format.md) §6), chiffré sous une phrase d'export
(Argon2id, 256 Mio, t = 3, p = 4) ; réauthentification exigée. L'export en
clair (CSV) existe derrière une réauthentification et un avertissement
explicite, jamais par défaut. L'**import** se fait dans `vault-parse`, sans
capacité : formats d'Obsidienne (O.2), puis KDBX 4, export JSON de Bitwarden
(clair et chiffré) et CSV génériques (O.3). Aucun déclencheur, aucun script,
aucun réglage n'est importé.
*Raison* : V11, V21.
*Écarté* : export KDBX en écriture (Q7) : utile pour quitter Obsidienne, mais
une seconde surface cryptographique à écrire.
*Coût si l'on se trompe* : un import raté se refait ; un export en clair laissé
sur un disque est la faute qu'on prévient par l'avertissement.

## 10. TOTP, clés d'accès, SSH

### D21 — TOTP, avec un avertissement

**Décision** : codes TOTP (RFC 6238, HMAC-SHA-1 et SHA-256) au jalon O.3, sur
l'hôte, avec les vecteurs des RFC. L'interface avertit : un TOTP rangé avec le
mot de passe du même site ramène deux facteurs à un ; un coffre séparé pour les
TOTP est proposé (Q4).
*Coût si l'on se trompe* : deux crates de plus (`hmac`, `sha1`), à lister.

### D22 — Agent SSH à l'étape 7

**Décision** : `vaultd` fait **agent SSH** : la clé privée ne quitte jamais
`vaultd` ; le client SSH de Silex (jalon 7.7) tient `vault:ssh-sign(clé)` et
demande une **signature** ; chaque usage est confirmé, ou approuvé pour la
session (choix de l'utilisateur). Ed25519 seul, par la crate que Silex choisira
pour tout le système. `sshd` (7.8) reste sur `accountd` pour les clés publiques
autorisées ([CPT] §13).

### D23 — Clés d'accès plus tard

**Décision** : un type d'entrée `Passkey` (identifiant de justificatif, `rpId`,
clé privée ES256, compteur) est **réservé** dans le format et **refusé** en
v1. Il faut un navigateur ou un client WebAuthn sur Silex, et aucun n'est
prévu. C'est la vraie défense contre l'hameçonnage (V7).

## 11. Code, dépôt, versions

### D24 — Bibliothèques `no_std`, sans `unsafe`, sans autre dépendance

**Décision** : toutes les bibliothèques sont `#![no_std]` + `alloc`,
`#![forbid(unsafe_code)]`, `#![deny(missing_docs)]`, construites pour une cible
sans `std` à chaque vérification, passées sous Miri. L'effacement passe par
`zeroize`, que les primitives RustCrypto emploient déjà : l'`unsafe` qu'il
contient (écritures volatiles) reste dans une crate tierce, publique et très
employée ; Obsidienne n'écrit **pas** sa propre crate d'effacement.
*Raison* : une seule façon d'effacer dans tout le processus, la même que
celle des clés internes des primitives ; une crate maison dupliquerait
l'`unsafe` sans le rendre plus sûr.
*Écarté* : crate `obsidienne-efface` maison (`write_volatile` + barrière) ;
gardée en réserve si `zeroize` devait être retiré (Q8).
*Coût si l'on se trompe* : `zeroize` change ou disparaît : la réserve existe.

### D25 — L'aléa vient de l'appelant

**Décision** : les bibliothèques ne tirent jamais leur aléa elles-mêmes ; elles
reçoivent une source (`trait`) : `rt::random` sur Silex (RDSEED/RDRAND mêlés
dans un ChaCha20, [OS] 4.6), le système hôte dans les outils, un générateur à
graine fixe dans les tests.
*Raison* : tests déterministes, vecteurs reproductibles, et aucune dépendance
`getrandom` dans les bibliothèques.
*Écarté* : `rand_core::OsRng` dans les bibliothèques.
*Coût si l'on se trompe* : un appelant qui fournit une mauvaise source ;
`vaultd` est le seul appelant en production.

### 11.1 Organisation du code

| Crate (prévue) | Jalon | Contenu |
|---|---|---|
| `onyx-crypto` | O.1 | Onyx (D29) : enveloppes sûres des primitives, types secrets ; rien du coffre. Extraite le 2026-12-11 dans le dépôt [`silex-forge/onyx`](https://github.com/silex-forge/onyx), prise à la révision de `onyx.rev` |
| `obsidienne-format` | O.1 | hiérarchie de clés du coffre, encodage canonique, `head`, catalogue, entrées, export, anti-retour |
| `obsidienne-fuzz` | O.1 | hôte, non publiée : propriétés, fuzzing maison, vecteurs, attaques |
| `obsidienne-core` | O.2 | moteur : automate, entrées, tickets, stockage abstrait, coupures |
| `obsidienne-gen` | O.2 | générateur de mots de passe et de phrases, listes de mots |
| `obsidienne-import` | O.3 | KDBX 4, Bitwarden JSON, CSV |
| `obsidienne-totp` | O.3 | RFC 4226 et 6238 |
| `obsidienne` (outil hôte) | O.2 | `obsidienne new`, `add`, `list`, `export`… sur un dossier, pour les tests et l'inspection |

`vaultd`, `vault-parse`, `vault-ui` et `silex-proto-fill` vivent dans Silex
(comme les autres services), assemblés à partir de ces crates (O.4, O.5).

### D26 — Une pierre à part

**Décision** : Obsidienne est un dépôt à part (`silex-forge/obsidienne`), versions
propres : 0.1.0 est la conception ; le jalon O.N livre 0.(N+1).0.
*Raison* : modèle de menace distinct de celui des comptes ; analyseurs
hostiles loin d'`accountd` ; le cœur (O.1 à O.3) se fait sur l'hôte.
*Coût si l'on se trompe* : un dépôt de plus à suivre.

### D27 — Pas de serveur, pas de compte en ligne

**Décision** : Obsidienne n'ouvre jamais de connexion réseau, à aucun jalon.
*Raison* : §1.4.

### D28 — Rust seulement, aucun code C

**Décision** (décidé par l'utilisateur le 2026-12-11 : « bibli rust... pas de
C ! ») : aucune dépendance C, aucune liaison FFI, aucune crate `*-sys`, aucun
`cc`, `cmake`, `bindgen` ni `pkg-config` dans l'arbre de dépendances, y compris
en dépendance de développement ou de construction, et rien de tel dans
`check.sh` ni l'intégration continue. `check.sh` le vérifie par `cargo tree`
pour l'hôte et pour `x86_64-unknown-none`. La vérification croisée contre la
référence C d'Argon2 et contre OpenSSL se fait **par vecteurs** : valeurs
engendrées une fois hors du dépôt (outils et versions écrits dans chaque
fichier et au [format §4](format.md#4-primitives-et-crates--état-daudit-vérifié)),
versées comme vecteurs de test documentés, avec les vecteurs officiels des
RFC ; aucun code C n'est compilé ni appelé par le projet.
*Raison* : un coffre ne doit dépendre que de ce que la chaîne Rust vérifie ;
une liaison C ferait entrer de l'`unsafe`, une seconde chaîne de
construction et une surface d'attaque que les lints et Miri ne voient pas.
*Écarté* : libsodium, la référence C d'Argon2 ou OpenSSL par FFI ; appeler
OpenSSL depuis les tests (la version 0.1.1 le faisait par Python : retiré en
0.1.3).
*Coût si l'on se trompe* : la vérification croisée ne se rejoue pas
d'elle-même ; changer une crate ou le format demande de réengendrer les
vecteurs hors du dépôt. Constat : `cpufeatures` tire `libc` (déclarations FFI
du C du système) seulement pour aarch64 et loongarch sous Linux, Android et
Apple — aucune des cibles construites ; à surveiller si Silex vise aarch64.

### D29 — La cryptographie est commune : Onyx

**Décision** (décidé par l'utilisateur le 2026-12-11 : « Les bibli crypto
serviront pour tout le système ») : la couche cryptographique écrite à O.1
est la crate `onyx-crypto`, qui deviendra le projet commun **Onyx**, dont
dépendront Obsidienne, les comptes (`accountd`), Géode (signatures, hachage),
Ardoise (chiffrement par utilisateur), puis TLS et SSH. Elle a vécu dans ce
dépôt jusqu'à la fin d'O.1, puis a été extraite telle quelle, avec son
historique, dans son propre dépôt (`silex-forge/onyx`, Onyx 0.1.0, le
2026-12-11). Obsidienne la prend à une révision git exacte, écrite dans
`onyx.rev`, que `check.sh` recoupe avec `Cargo.toml` et `Cargo.lock` ; ses
vecteurs, ses coffres de test et son format n'ont pas changé d'un octet.
Son interface ne sait rien du coffre : la hiérarchie de clés (`keys`), les
étiquettes `obsidienne.*` et tout le format sont dans `obsidienne-format`.
Ce qu'elle garantit par construction :

- un nonce XChaCha20-Poly1305 (`aead::Nonce`) ne naît que de 24 octets d'aléa,
  ne se copie ni ne se clone, et `seal` le consomme : le réutiliser ne compile
  pas (test de documentation `compile_fail`) ;
- toute dérivation HKDF-SHA-512 nomme un `Domain`, étiquette non vide placée
  en tête de `info` ;
- Argon2id refuse les paramètres sous ses planchers (64 Mio, t = 3) ;
- les clés (`Key32`, `SecretBytes`) s'effacent à la libération, ne sont ni
  `Clone` ni `Copy`, et leur `Debug` ne montre que leur forme ;
- l'aléa vient d'une `RandomSource` fournie par l'appelant, qui peut refuser ;
  chaque fonction qui en tire rend alors une erreur, jamais une valeur faible ;
- versions épinglées, vecteurs officiels, `#![no_std]` + `alloc`,
  `#![forbid(unsafe_code)]`, aucun code C (D28).

*Raison* : un seul endroit où les primitives sont choisies, enveloppées,
testées et un jour auditées, pour tout le système.
*Coût* : chaque changement d'interface touche tous les clients ; les
étiquettes de domaine et la forme de `info` sont figées par les vecteurs des
coffres. Le changement de 0.1.4 laisse le format octet pour octet identique
(les coffres de test n'ont pas changé).

## 12. Interfaces attendues des autres projets

| # | De qui | Quoi | Jalon de l'autre projet | Jalon d'Obsidienne |
|---|---|---|---|---|
| X1 | Silex (`accountd`) | `vault_key(uid)` : VSK = HKDF-SHA-512 d'UMK ([`format.md`](format.md) §3.1) remise à `vaultd` à la connexion **et** à chaque déverrouillage | 3.8 | O.4 |
| X2 | Silex (`accountd`) | 48 octets réservés dans l'enregistrement de compte pour `(génération, empreinte)` du coffre ; lecture et écriture par l'étiquette « coffre » | 3.8 | O.4 |
| X3 | Silex (`accountd`) | `ReauthTicket` : vérification du mot de passe sur le chemin de confiance, liée à une action nommée, usage unique, 30 s ; même barème de délais | 3.8 (console), 6.5 (graphique) | O.4, O.5 |
| X4 | Silex (`sessiond`) | lance un `vaultd` par session, le relance, lui transmet ses capacités | 3.8 | O.4 |
| X5 | Silex (`permd`) | ressources `vault:fill` et `vault:ssh-sign(clé)` ; déclaration au manifeste | 3.6 | O.5, O.6 |
| X6 | Silex (É3) et Ardoise | domaine `org.silex.vault` par uid, chiffré ; `rename` remplaçant atomique ; `sync` qui garantit l'ordre « entrées avant `head` » | 3.4, 3.9 | O.4 |
| X7 | Silex (É3) | services marqués `secret` : aucun vidage mémoire dans les rapports de panne ; confirmation qu'il n'y a pas de pagination sur disque | 3.x | O.4 |
| X8 | Silex (`rt`) | `rt::random` ; refus explicite sans entropie matérielle | 3.1 | O.4 |
| X9 | Silex (compositeur, `silex-comp-core`) | drapeau de surface **non capturable** ; routage de `FillRequest` ; série d'événement ; identité de la surface au focus ; `ConsentTicket` | 6.x | O.5 |
| X10 | Silex (compositeur) | entrée de presse-papiers **sensible** (un collage, 30 s, jamais à `clipboard-read`) | 6.x | O.5 |
| X11 | Jaspe | `MaskedText` ; composants de `vault-ui` | — | O.5 |
| X12 | Géode | identité d'application stable et attestée ; capacité `browser` déclarable au manifeste et visible à l'installation | G.2 (fiche) | O.5 |
| X13 | Silex (É7) | client SSH qui signe par l'agent de `vaultd` | 7.7 | O.6 |
| X14 | Basalte | révoquer une capacité `Memory` après une lecture (`OneShot`) ; à vérifier, sinon `vaultd` réécrit la zone à zéro au bout de 5 s | — | O.4 |

## 13. Cibles (non mesurées)

- Code : format et cryptographie ≈ 2 000 lignes ; moteur et générateur ≈ 2 000 ;
  imports ≈ 2 000 ; `vaultd` ≈ 1 500 ; `vault-ui` ≈ 2 500 (estimations).
- Mémoire de `vaultd` : < 2 Mio au repos pour 1 000 entrées ; 256 Mio pendant
  moins d'une seconde pour un Argon2id de coffre renforcé ou d'export.
- Ouverture d'un coffre de 1 000 entrées (sans Argon2id) : < 10 ms ; remise
  d'un secret : < 1 ms hors interface.

## Sources

Consultées le 2026-12-11, sauf mention.

- [S1] CVE-2023-32784, preuve de concept : <https://github.com/vdohney/keepass-password-dumper>
- [S2] Silver, Jana, Boneh, Chen, Jackson, *Password Managers: Attacks and Defenses*, USENIX Security 2014
- [S3] KeePass, *KDBX 4* : <https://keepass.info/help/kb/kdbx_4.html>
- [S4] Bitwarden, *Security White Paper* : <https://bitwarden.com/help/bitwarden-security-white-paper/>
- [S5] 1Password, *About your Secret Key* : <https://support.1password.com/secret-key-security/>
- [S6] pass : <https://www.passwordstore.org/>
- [S7] Apple, *Keychain data protection* : <https://support.apple.com/guide/security/keychain-data-protection-secb0694df1a/web>
- [S8] freedesktop, *Secret Service API* : <https://specifications.freedesktop.org/secret-service-spec/latest/>
- [S9] GNOME Keyring, *Security Philosophy* : <https://wiki.gnome.org/Projects/GnomeKeyring/SecurityPhilosophy>
- [S10] LastPass, *Notice of recent security incident* (22 décembre 2022) : <https://blog.lastpass.com/posts/notice-of-recent-security-incident>
- [S11] RFC 9106, *Argon2 Memory-Hard Function for Password Hashing and Proof-of-Work Applications*
- [S12] RFC 5869, *HMAC-based Extract-and-Expand Key Derivation Function (HKDF)*
- [S13] RFC 8439, *ChaCha20 and Poly1305 for IETF Protocols* ; draft-irtf-cfrg-xchacha-03, *XChaCha: eXtended-nonce ChaCha and AEAD_XChaCha20_Poly1305*
- [S14] RustCrypto, `chacha20poly1305`, README (mention de l'audit de NCC Group, rapport public du 2020-02-26) : <https://github.com/RustCrypto/AEADs/tree/master/chacha20poly1305>
- [S15] RustCrypto, `password-hashes`, ticket 940 (« I don't think `argon2` has ever been audited », 2026-10-18) : <https://github.com/RustCrypto/password-hashes/issues/940>
- [S16] RustCrypto, `KDFs`, ticket 215 (bloc de sortie de `expand_multi_info` laissé sur la pile, `hkdf` 0.12.4 et 0.13.0) : <https://github.com/RustCrypto/KDFs/issues/215>
- Non vérifiés ici : CVE-2023-24055 (déclencheurs d'export de KeePass) ; clic détourné des extensions de gestionnaires de mots de passe (DEF CON 2025).
