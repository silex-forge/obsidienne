# Jalon O.2 — Moteur du coffre, sur l'hôte (0.3.0)

Conception : D1, D3, D5 à D8, D15 à D20, D25 de la
[conception](../design/conception.md) ; format : §6 (export, figé ici), §7,
§8 du [format](../design/format.md). Attend : [O.1](o1-format-crypto.md).

## Ce qu'il prouve

Que le moteur que `vaultd` emploiera tient les règles de la conception sans
Silex : il ne remet un secret que sur un ticket de consentement valide, pour
une identité ou une origine liée, une fois ; il exige une réauthentification
pour tout ce qui expose ; il efface ses clés au verrouillage et à
l'inactivité ; une coupure à n'importe quelle écriture laisse l'ancienne
génération ou la nouvelle ; le générateur est uniforme et son entropie
calculée ; l'export ne contient aucun clair.

## Livrables

- `crates/obsidienne-core` (`no_std` + `alloc`) : modules `vault` (automate),
  `entries`, `binding` (liens et correspondance exacte), `ticket`, `clock`
  (trait d'horloge monotone), `store` (trait de stockage), `export`,
  `throttle` (barème des délais de la phrase renforcée).
- `crates/obsidienne-gen` (`no_std` + `alloc`) : `password`, `passphrase`,
  `wordlist` (interface de liste : la liste est un **paramètre**, validée à
  la construction ; **aucune liste n'est embarquée** tant que sa licence n'est
  pas confirmée, Q3), `entropy`.
- Outil hôte `obsidienne` (crate `obsidienne-cli`, `std`) : `new`, `add`,
  `list`, `show` (après confirmation), `generate`, `export`, `import`,
  `inspect` (en-tête en clair seulement) sur un dossier ; la VSK de l'hôte est
  lue d'un fichier de **test** passé en argument (jamais de clé réelle).
- `obsidienne-fuzz` : stockage simulé à coupure, horloge simulée, cibles
  `export_open`, `engine_ops` (suite d'opérations aléatoires contre un modèle).

## Signatures (indicatives)

```rust
pub trait Store {                     // dossier du coffre ; Ardoise sur Silex, fichiers sur l'hôte, mémoire en test
    fn read(&self, name: &FileName, budget: &mut Budget) -> Result<Vec<u8>, StoreError>;
    fn write_new(&mut self, name: &FileName, bytes: &[u8]) -> Result<(), StoreError>; // création exclusive
    fn sync(&mut self) -> Result<(), StoreError>;
    fn replace(&mut self, from: &FileName, to: &FileName) -> Result<(), StoreError>; // rename remplaçant
    fn remove(&mut self, name: &FileName) -> Result<(), StoreError>;
    fn list_entries(&self, out: &mut Vec<FileName>) -> Result<(), StoreError>;
}
pub trait Counter {                   // accountd sur Silex (X2), mémoire en test
    fn load(&self) -> Result<Option<RollbackRecord>, CounterError>;
    fn store(&mut self, record: &RollbackRecord) -> Result<(), CounterError>;
}
pub trait MonotonicClock { fn now(&self) -> Instant; }

pub enum Vault<S: Store, C: Counter> { Locked(Locked<S, C>), Open(Open<S, C>) }
impl<S: Store, C: Counter> Locked<S, C> {
    pub fn create(store: S, counter: C, vsk: Key32, options: CreateOptions, rng: &mut dyn RandomSource) -> Result<Open<S, C>, VaultError>;
    pub fn open(self, vsk: Key32, passphrase: Option<&[u8]>, now: Instant) -> Result<Open<S, C>, (Self, VaultError)>;
}
impl<S: Store, C: Counter> Open<S, C> {
    pub fn lock(self) -> Locked<S, C>;                              // efface VSK, VK, K_cat, K_wrap
    pub fn tick(self, now: Instant) -> Vault<S, C>;                 // inactivité
    pub fn candidates(&self, who: &Requester, now: Instant) -> Result<Vec<Candidate>, VaultError>;
    pub fn release(&mut self, ticket: ConsentTicket, entry: EntryId, fields: FieldSet, now: Instant) -> Result<SecretBundle, VaultError>;
    pub fn list(&self, query: &Query) -> Vec<Summary>;              // pour vault-ui seulement
    pub fn reveal(&mut self, auth: ReauthTicket, entry: EntryId, now: Instant) -> Result<SecretBundle, VaultError>;
    pub fn upsert(&mut self, draft: EntryDraft, rng: &mut dyn RandomSource, now: Instant) -> Result<EntryId, VaultError>;
    pub fn delete(&mut self, auth: ReauthTicket, entry: EntryId, now: Instant) -> Result<(), VaultError>;
    pub fn bind(&mut self, auth: ReauthTicket, entry: EntryId, link: Link, now: Instant) -> Result<(), VaultError>;
    pub fn export(&mut self, auth: ReauthTicket, passphrase: &[u8], params: &KdfParams, rng: &mut dyn RandomSource, now: Instant) -> Result<Vec<u8>, VaultError>;
    pub fn import(&mut self, file: &[u8], passphrase: &[u8], rng: &mut dyn RandomSource, now: Instant) -> Result<ImportReport, VaultError>;
    pub fn reinforce(&mut self, auth: ReauthTicket, passphrase: &[u8], params: &KdfParams, rng: &mut dyn RandomSource, now: Instant) -> Result<(), VaultError>;
}
pub enum Requester { App(AppId), Browser { app: AppId, origin: WebOrigin } }
pub trait TicketVerifier {            // compositeur (consentement) et accountd (réauthentification) sur Silex
    fn consent(&mut self, ticket: &ConsentTicket, entry: &EntryId, now: Instant) -> Result<Requester, TicketError>;
    fn reauth(&mut self, ticket: &ReauthTicket, action: Action, now: Instant) -> Result<(), TicketError>;
}

// obsidienne-gen
pub struct PasswordPolicy { pub length: u16, pub classes: ClassSet, pub exclude: AsciiSet }
pub fn password(policy: &PasswordPolicy, rng: &mut dyn RandomSource) -> Result<(SecretBytes, EntropyBits), GenError>;
pub fn passphrase(words: u8, separator: u8, list: &WordList, rng: &mut dyn RandomSource) -> Result<(SecretBytes, EntropyBits), GenError>;
pub fn uniform_below(bound: u32, rng: &mut dyn RandomSource) -> Result<u32, GenError>; // rejet
```

## Tâches (TDD)

1. **Stockage et compteur simulés** — `MemStore` qui peut être « coupé » après
   la n-ième opération (les opérations suivantes échouent, l'état est figé
   tel quel) ; `MemCounter`.
2. **Créer et ouvrir** — créer un coffre vide, le verrouiller, le rouvrir ;
   mauvaise VSK → `Authentication` et l'objet `Locked` rendu intact ;
   `CounterMissing` sur une génération > 1 sans état rangé.
3. **Entrées** — `upsert` crée une entrée (nouvelle EK, version 1), la modifie
   (version + 1, **nouvelle** EK, ancien fichier effacé après la mise en place
   de `head`) ; `delete` exige un ticket ; propriété contre un modèle
   (`BTreeMap`) sur 10 000 suites d'opérations à graine fixe.
4. **Écriture atomique** — `coupure_a_chaque_ecriture` : pour chaque
   opération d'écriture d'un `upsert` et d'un `delete`, couper après elle, puis
   rouvrir : l'état est celui d'avant ou celui d'après, jamais un mélange ;
   orphelins effacés à l'ouverture suivante.
5. **Correspondance** — `binding::matches` : identité exacte ; origine exacte
   (format §2.2) ; table `attaque_v7_origine_voisine` ; une identité
   `local.<SHA-256>` refusée comme cible de lien par défaut.
6. **Remise** — `candidates` ne rend que titre et identifiant ;
   `release` sans ticket valide, avec un ticket réemployé, expiré, lié à une
   autre entrée → `BadTicket` (`attaque_v1_demande_sans_ticket`) ; identité
   étrangère → `NotBound` (`attaque_v2_identite_etrangere`) ; le corps
   déchiffré est effacé avant le retour (allocateur de test).
7. **Réauthentification** — `reveal`, `delete`, `bind`, `export`,
   `reinforce` sans ticket ou avec un ticket d'une autre action →
   `ReauthRequired` (`attaque_v10_reveler_sans_reauth`).
8. **Verrouillage** — `lock` puis tout appel → `Locked` ; `verrou_efface_les_cles`
   (allocateur de test : zones des clés à zéro) ; `inactivite_verrouille`
   (horloge simulée, 5 min par défaut, réglage du catalogue respecté).
9. **Coffre renforcé** — `reinforce` réenveloppe VK seulement (aucun fichier
   d'entrée réécrit) ; rouvrir exige la phrase ; `delais_phrase_renforcee` :
   barème de [CPT] §6.2 sur horloge simulée.
10. **Presse-papiers** — `politique_presse_papiers_coupe_par_defaut` : le
    réglage est faux à la création ; le basculer exige un ticket.
11. **Générateur** — `uniform_below` : `rejet_sans_modulo` (source
    déterministe qui force un rejet, vérifie qu'il y a un second tirage) ;
    `generateur_uniforme` (χ² sur 10⁶ tirages, seuil à 99,9 %) ;
    entropie calculée = `longueur × log2(|alphabet|)` arrondie vers le bas au
    dixième ; classes exigées toutes présentes sans biais (tirage par rejet
    du mot entier) ; `WordList::new` refuse une liste de moins de 2 mots, un
    doublon, un mot vide ou non conforme, et exige un séparateur si la liste
    n'est pas sans préfixe ; tests sur une liste de démonstration fabriquée
    dans le test (aucune liste tierce).
12. **Export et import** — format §6 figé ici (document mis à jour dans le
    même commit) ; aller-retour ; `export_sans_clair` ; import d'un export
    → nouvelles EK et nouveaux identifiants, même contenu ; export hostile
    fuzzé (`export_open`).
13. **Outil hôte** — tests d'intégration de `obsidienne new/add/list/export/import`
    sur un dossier de test, avec une VSK de démonstration.

## Avancement

| Tâche | Version | État |
|---|---|---|
| 1. Stockage et compteur simulés | 0.2.3 | fait : `store` (noms typés et analysés strictement, lecture et liste bornées par l'appelant), `MemStore` (coupure après la n-ième opération qui modifie ; état après panne : tout gardé, tout perdu depuis la dernière synchronisation, ou contenus non synchronisés tronqués), `counter` (`MemCounter`, panne simulée) |
| 2. Créer et ouvrir | 0.2.4 | fait : `vault` (`Locked`, `Open`), création d'un coffre vide, verrouillage, réouverture ; mauvaise clé → `Format(Authentication)` et `Locked` rendu intact ; `Rollback`, `Forked`, `CounterMissing` à travers le moteur ; compteur avancé seulement après authentification ; création coupée à chaque opération : pas de coffre, ou le coffre entier |
| 3. Entrées | 0.2.5 | fait : `entries` (`EntryDraft`, `upsert`, `delete`, `reveal`, `records`), `ticket` (`ReauthTicket`, `Action`, `TicketVerifier`, `MemTickets`), `clock` (`Instant`) ; version + 1 et nouvelle EK à chaque modification, ancien fichier effacé après la mise en place de `head` ; `delete` et `reveal` sur ticket ; modèle `BTreeMap` sur 10 000 suites à graine fixe |
| 4. Écriture atomique | 0.2.8 | fait : `coupure_a_chaque_ecriture` (création, modification, suppression ; chaque opération ; trois états de panne) : avant ou après, jamais un mélange ; restes (`head.new`, fichiers non cités) effacés à l'ouverture, au mieux (`MAX_NAMES`) |
| 5. Correspondance | 0.2.9 | fait : `binding::matches` (identité exacte, origine exacte), `attaque_v7_origine_voisine`, `local.…` refusée comme cible (`LocalTarget`) |
| 6. Remise | 0.2.10 | fait : `candidates`, `release` sur `ConsentTicket` ; `attaque_v1_demande_sans_ticket`, `attaque_v2_identite_etrangere` ; effacement prouvé à l'allocateur de test. Écart : le demandeur est rendu par le vérificateur du ticket, jamais passé à `release` ; TOTP non remis |
| 7. Réauthentification | 0.2.10 | fait pour `reveal`, `delete`, `bind` (`attaque_v10_reveler_sans_reauth`) ; `export` et `reinforce` avec les tâches 12 et 9 |
| 8. Verrouillage | 0.2.12 | fait : `session::Vault`, `VaultError::Locked`, `inactivite_verrouille`, `verrou_efface_les_cles` (tas seulement : la pile n'est pas vue) |
| 10. Presse-papiers | 0.2.12 | fait : `politique_presse_papiers_coupe_par_defaut`, `Open::configure` sur ticket `Action::Configure` |

Écarts, tâche 3 : le vérificateur de tickets est un troisième paramètre du
coffre (`Locked<S, C, T>`) ; `upsert` prend l'heure UTC (dates de
l'enregistrement) et pas d'instant ; `delete` prend l'aléa (le catalogue est
rescellé sous un nouveau nonce) ; `reveal` rend un `EntryBody`, écrit dès
cette tâche parce que le modèle doit relire les secrets ; `list` est
`records()`, la tranche des enregistrements (tout sauf les secrets) ; un
ticket est lié à l'action **et** à l'entrée (`Action::Delete(id)`) ;
`upsert` ne change pas les liens d'une entrée existante
(`ReauthRequired` : ce sera `bind`, tâche 7) ; une écriture en place mais
sans garantie rend `Unsettled(NotDurable | CounterBehind)`.

Écarts aux signatures indicatives, tâche 2 : `VaultError` enveloppe les
refus du format, du stockage et du compteur (`Format(Authentication)`,
`Format(CounterMissing)`…) ; `create` ne prend pas d'options (le
renforcement vient avec la tâche 9) et `open` pas d'instant (l'inactivité
vient avec la tâche 8) ; `create` refuse un compteur non vide
(`StaleCounter`) ; `Store` et `Counter` sont aussi implémentés pour un
emprunt (`&mut S`), pour que l'appelant garde son dossier après un échec.
La mise en place de `head` synchronise le renommage avant de ranger l'état
au compteur (format §8, corrigé).

`Store::read` prend une borne en octets (`max`) plutôt qu'un `Budget` : le
moteur la tire du format (`limits`) fichier par fichier ; `Store::list` en
prend une en nombre de noms.

## Tests d'attaque

`attaque_v1_demande_sans_ticket`, `attaque_v2_identite_etrangere`,
`attaque_v7_origine_voisine`, `attaque_v10_reveler_sans_reauth`,
`attaque_v12_*` rejoués à travers le moteur, `attaque_v19_*` (coupures),
`attaque_v22_essais_phrase`.

## Critère de fin

Porte de qualité verte ; une heure de fuzzing par cible (`export_open`,
`engine_ops`) ; mutations sans survivant dans `obsidienne-core` et
`obsidienne-gen` (ou justifiés ici) ; mesures consignées : ouverture d'un
coffre de 1 000 entrées, remise d'un secret, mémoire du moteur ouvert à
1 000 entrées.
