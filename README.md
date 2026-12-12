# Orion (ORN) — nœud expérimental

Orion est un prototype Rust d’une chaîne à comptes avec signatures
post-quantiques ML-DSA-65, preuve de travail BLAKE3, API REST et propagation
gossip iroh avec synchronisation rapide par en-têtes et snapshot d’état.
**Ce logiciel n’est pas un mainnet audité : n’y envoyez pas de fonds réels.**
Le protocole V3 reste expérimental; gouvernance et engagements d’état ne sont
pas finalisés.

## Protocole V3 expérimental

V3 introduit un nouvel identifiant de chaîne et des engagements d’état
`state_root` dans chaque en-tête, calculés sur les comptes après transactions
et récompense du mineur. Les données V1/V2 ne sont pas migrées : sauvegardez-les
séparément puis utilisez un nouveau répertoire de données.

Un nœud neuf valide d’abord les en-têtes depuis genesis (liens, preuve de
travail, difficulté et travail cumulé), télécharge ensuite le snapshot de la
hauteur `max(0, pointe - 50)`, vérifie localement son `state_root`, puis récupère
et exécute uniquement les 50 derniers blocs complets. Les nœuds non-archive
conservent automatiquement au plus 100 blocs complets dans `blocks.jsonl`, un
checkpoint d’état dans `checkpoint.json`, l’état courant dans `state.json` et
les en-têtes légers nécessaires à la validation.

**Limite de confiance du fast sync :** la racine lie le snapshot à l’en-tête,
mais un nœud qui n’a pas les anciens corps de blocs ne peut pas rejouer ni
prouver indépendamment toutes les anciennes transitions d’état. La synchronisation
ne constitue donc pas une preuve d’exécution historique ni un audit du consensus.
Le protocole V3 reste expérimental; n’y envoyez pas de fonds réels.

`--archive` désactive l’élagage et conserve tout `blocks.jsonl` depuis genesis.
Activez-le dès le premier lancement : un historique déjà élagué ne peut pas
être reconstitué localement. Un nœud archive doit synchroniser depuis un pair
qui possède l’historique complet.

## Compilation et démarrage

Prérequis : Rust stable récent et un compilateur C (PQClean compile du code
natif).

```sh
cargo test
cargo build --release
./target/release/orion-node --threads 1
```

Le nœud crée `wallet.json` chiffré à côté de l’exécutable, affiche l’adresse,
utilise `orion-data/` pour la chaîne, élague les blocs par défaut et démarre le
minage. Pour conserver volontairement toute l’histoire, lancez-le avec
`--archive`. Au premier lancement, définissez `ORION_WALLET_PASS` ou saisissez
un mot de passe à l’invite. Un mot de passe vide (Entrée) conserve le démarrage sans saisie, mais
ne protège pas réellement le wallet contre une personne ayant accès au fichier.
La clé est dérivée avec Argon2id puis BLAKE3 et le fichier est authentifié et
chiffré avec AES-256-GCM. Le mot de passe choisi doit être fourni à chaque
lancement. En l’absence de terminal interactif, le nœud utilise le mode vide;
définissez `ORION_WALLET_PASS` pour déverrouiller un wallet protégé. L’API est
strictement limitée à `127.0.0.1:8080`. `--no-mine` désactive le minage;
`--threads N` définit le nombre de workers. Le NodeID iroh est stable et sa clé
est conservée dans `orion-data/node-secret.key`. `--wallet-path` permet de
choisir un fichier wallet distinct pour chaque instance.

Pour rejoindre un réseau existant, passez au moins un NodeID affiché par un
nœud déjà connecté. Les NodeID connus sont conservés dans
`orion-data/peers.json`. La découverte mDNS sur le réseau local résout les
NodeID en adresses directes. Par défaut, le nœud annonce aussi son port de
découverte sur la DHT publique Mainline avec un identifiant dérivé du hash
Genesis. Les adresses trouvées sont vérifiées par un échange UDP signé avec la
clé d’identité Iroh; le NodeID et le port Iroh sont ajoutés au lookup local
avant la connexion Iroh et le gossip. La DHT sert uniquement à la découverte :
aucun relais ni serveur Orion n’est utilisé. La bibliothèque Mainline utilise
ses pairs d’amorçage publics par défaut pour rejoindre la DHT.

Le franchissement NAT et le hole punching sont best-effort. Ils peuvent échouer
derrière certains NAT symétriques, pare-feux ou lorsque le port externe n’est
pas conservé. Aucune ouverture de port ni relais n’est configuré
automatiquement. En cas d’échec, fournissez un NodeID joignable avec
`--peer <NODE_ID>` ou utilisez mDNS sur le même réseau local.
`--manual-peers-only` désactive les connexions automatiques à des pairs
inconnus :

```sh
./target/release/orion-node --peer <NODE_ID>
```

La découverte peut aussi être contrôlée indépendamment avec `--no-mdns` et
`--no-dht`; les deux options peuvent être combinées. Les annonces, recherches
DHT et handshakes UDP sont limités en fréquence. Les messages gossip et
heartbeats expirent après 120 secondes; les pairs qui dépassent les limites ou
transmettent des données invalides sont temporairement bannis.

Le transport Iroh reste direct uniquement : les relais et services DNS tiers
d’Iroh sont désactivés. `--peer` requiert une adresse résolue via mDNS, la DHT
Mainline ou `peers.json`; un NodeID sans adresse ne suffit pas à traverser un
NAT.

Le binaire Windows précompilé est `orion.exe`; lancez-le dans PowerShell avec
`.\orion.exe --threads 1`. Le binaire Linux précompilé est `orion-linux`;
utilisez `./orion-linux --threads 1`.

### Windows et compilation croisée depuis Linux

Compilation native sous Windows avec Rust MSVC :

```powershell
cargo build --release
.\target\release\orion-node.exe --threads 1
```

Depuis Linux x86-64, installer Rust et le linker MinGW, puis compiler la cible
Windows GNU :

```sh
rustup target add x86_64-pc-windows-gnu
sudo apt-get update
sudo apt-get install -y mingw-w64
cargo build --release --target x86_64-pc-windows-gnu
```

L’exécutable est `target/x86_64-pc-windows-gnu/release/orion-node.exe`.

## API locale

- `POST /wallet/new`
- `GET /balance/:address`
- `POST /transaction/send` — signe avec le wallet chargé par ce nœud. JSON :
  `recipient`, `amount_orn` (chaîne décimale, 6 chiffres max), `memo`.
- `GET /status`, `GET /peers`, `GET /feed`
- `GET /work?miner_address=orn1...`
- `POST /work/submit` — JSON : `job_id`, `miner_address`, `nonce`, `timestamp`.

Exemple d’envoi :

```json
{
  "recipient": "orn1...",
  "amount_orn": "0.5",
  "memo": ""
}
```

L’API de transaction ne reçoit plus de clé secrète : elle signe avec le wallet
déverrouillé au démarrage. L’API demeure sans authentification et ne doit être
accessible qu’à l’utilisateur local. `POST /wallet/new` renvoie une nouvelle
clé privée en réponse : ne l’utilisez pas depuis une page ou un client non
fiable et protégez immédiatement le résultat.

## SDK JavaScript

`orion-sdk.js` est sans dépendance. Exemple CommonJS :

```js
const createOrionSDK = require("./orion-sdk.js");
const orion = createOrionSDK();
const status = await orion.getStatus();
const balance = await orion.getBalance("orn1...");
```

Le SDK appelle l’API locale : `createWallet()`, `getBalance(address)`,
`sendTransaction(data)`, `getStatus()`, `getLivePeers()`, `getLiveFeed()`,
`getWork(minerAddress)` et `submitWork(data)`. Il ne signe pas localement :
`sendTransaction` transmet `recipient`, `amount_orn` et `memo`; le nœud utilise
son wallet local déverrouillé.

## Limites importantes

La synchronisation P2P, le choix de branche par travail cumulé et la reprise
après réorganisation sont expérimentaux et n’ont pas subi de tests multi-nœuds
ou d’audit indépendant. Il n’existe ni snapshot avec preuve d’état, ni
découverte globale garantie : la découverte Mainline et le hole punching
peuvent échouer selon le réseau et la disponibilité des pairs publics
d’amorçage; mDNS ne couvre que le LAN. `peers.json` et le gossip ne garantissent
pas la disponibilité ou la convergence. Le wallet accepte un mot de passe vide si l’utilisateur appuie
sur Entrée; ce mode n’est pas sûr pour des fonds réels. L’API n’a pas
d’authentification et `/wallet/new` renvoie une nouvelle clé privée. Une
compilation réussie ne certifie pas la sécurité du consensus ni l’aptitude à
recevoir des fonds. Voir
[la conception et les critères de lancement](docs/production-architecture.md).

Les limites de débit et bannissements sont volatils et conservés uniquement en
mémoire. `peers.json` conserve uniquement des NodeID Iroh valides, jamais
d’adresse IP ni de nom d’hôte; les erreurs réseau standard n’impriment pas les
adresses des pairs.
