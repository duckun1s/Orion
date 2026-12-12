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
cargo test -- --nocapture
cargo clippy --all-targets -- -D warnings
cargo fmt --check
node --test tests/orion-sdk.test.js
cargo build --release
```

Pour démarrer le binaire portable, lancez `./orion-linux` sous Linux ou
`.\orion.exe` dans PowerShell. Le premier lancement demande un mot de passe non
vide pour créer le wallet; les lancements suivants le demandent pour le
déverrouiller. La sortie indique l’adresse, le solde, l’état du minage et les
connexions, puis résume périodiquement l’activité.

Le nœud place le wallet chiffré, `api.token` et les données de chaîne sous
`orion-data/` par défaut (chemin relatif au répertoire courant), élague les
blocs par défaut et démarre le minage. `--data-dir <PATH>` déplace toutes ces
données vers un répertoire choisi par l’utilisateur. Pour conserver
volontairement toute l’histoire, lancez-le avec
`--archive`. Au premier lancement, définissez `ORION_WALLET_PASS` ou saisissez
un mot de passe non vide à l’invite. En mode non interactif, la variable
d’environnement est obligatoire. Le mot de passe est exigé à chaque lancement;
il dérive une clé via Argon2id puis BLAKE3 pour chiffrer le wallet avec
AES-256-GCM. `--insecure-empty-pass` autorise explicitement un mot de passe vide
et n’est prévu que pour les tests automatisés; ne l’utilisez pas pour un wallet
contenant des fonds. L’API écoute uniquement sur `127.0.0.1`; `--api-port`
choisit son port, avec `8080` par défaut et `0` pour laisser le système en
choisir un libre (le port choisi est affiché au démarrage). Les ports non nuls
inférieurs à 1024 sont refusés pour éviter les ports privilégiés. Un jeton
Bearer aléatoire est renouvelé au démarrage et écrit dans `<data-dir>/api.token`
avec les permissions restreintes lorsque le système de fichiers les prend en
charge. Sous Windows, les fichiers héritent des ACL du répertoire choisi;
vérifiez les ACL de ce répertoire si le support ne permet pas de permissions
privées. `--no-mine` désactive le minage; `--threads N` définit le nombre de
workers. Le NodeID iroh est stable et sa clé est conservée dans
`<data-dir>/node-secret.key`. Pour utiliser plusieurs instances en mode
portable, donnez à chacune un `--data-dir` différent et `--api-port 0`.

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
`.\orion.exe`. Le binaire Linux précompilé est `orion-linux`; utilisez
`./orion-linux`.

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

- Lecture publique : `GET /status`, `GET /balance/:address`, `GET /peers`,
  `GET /feed`, les routes `/block/*`, `GET /tx/:hash` et
  `GET /address/:address/txs`.
- Bearer requis : `POST /wallet/new`, `POST /transaction/send`,
  `GET /work?miner_address=orn1...` et `POST /work/submit`.
- `POST /wallet/new` chiffre un nouveau wallet dans
  `<data-dir>/wallets/<adresse>.json` avec le mot de passe du nœud et renvoie
  uniquement `{ "address": "orn1..." }`.
- `POST /transaction/send` signe avec le wallet chargé par ce nœud. JSON :
  `recipient`, `amount_orn` (chaîne décimale, 6 chiffres max), `memo`.
- `POST /work/submit` — JSON : `job_id`, `miner_address`, `nonce`, `timestamp`.
- `GET /block/latest`, `GET /block/:height` et `GET /block/hash/:hash`
  exposent les blocs complets encore conservés (fenêtre locale ou archive).
- `GET /tx/:hash` retourne une transaction avec `status` (`pending` ou
  `confirmed`), `block_height` et `confirmations`.
- `GET /address/:address/txs?limit=100` retourne l’historique récent, borné à
  1 000 entrées au maximum.

Toutes les routes sensibles exigent `Authorization: Bearer <token>`. Le jeton
se lit localement dans `<data-dir>/api.token`; il n’est pas écrit dans les logs.
Il change à chaque démarrage. L’API refuse les connexions qui ne sont pas
loopback; ne partagez pas le jeton et protégez l’accès à votre compte système.

Exemple d’envoi :

```json
{
  "recipient": "orn1...",
  "amount_orn": "0.5",
  "memo": ""
}
```

L’API de transaction ne reçoit pas de clé secrète : elle signe avec le wallet
déverrouillé au démarrage. La clé privée d’un wallet créé via l’API n’est jamais
renvoyée dans la réponse HTTP; le fichier chiffré reste sur le disque local.

## SDK JavaScript

`orion-sdk.js` est sans dépendance. Exemple CommonJS :

```js
const createOrionSDK = require("./orion-sdk.js");
const fs = require("node:fs");
const apiToken = fs.readFileSync("orion-data/api.token", "utf8");
const orion = createOrionSDK({ apiToken });
const status = await orion.getStatus();
const balance = await orion.getBalance("orn1...");
```

On peut aussi fournir `baseUrl` pour une autre adresse loopback. Le SDK appelle
l’API locale : `createWallet()` (résultat `{ address }` uniquement),
`getBalance(address)`,
`sendTransaction(data)`, `getStatus()`, `getLivePeers()`, `getLiveFeed()`,
`getWork(minerAddress)`, `submitWork(data)`, `getLatestBlock()`,
`getBlockByHeight(height)`, `getBlockByHash(hash)`, `getTransaction(hash)` et
`getAddressTransactions(address)`. Il ne signe pas localement :
`sendTransaction` transmet `recipient`, `amount_orn` et `memo`; le nœud utilise
son wallet local déverrouillé.

## Limites importantes

La synchronisation P2P, le choix de branche par travail cumulé et la reprise
après réorganisation restent expérimentaux et n’ont pas subi d’audit
indépendant. Le fast sync vérifie le `state_root` du snapshot contre l’en-tête,
mais ne prouve pas l’exécution des anciennes transactions. La découverte
Mainline et le hole punching peuvent échouer selon le réseau et la disponibilité
des pairs publics d’amorçage; mDNS ne couvre que le LAN. `peers.json` et le
gossip ne garantissent ni disponibilité ni convergence. Une compilation ou des
tests réussis ne certifient pas la sécurité du consensus ni l’aptitude à
recevoir des fonds réels. Consultez le [rapport d’audit local](AUDIT_REPORT.md),
[LEGAL.md](LEGAL.md) et
[la conception et les critères de lancement](docs/production-architecture.md).

Les limites de débit et bannissements sont volatils et conservés uniquement en
mémoire. `peers.json` conserve uniquement des NodeID Iroh valides, jamais
d’adresse IP ni de nom d’hôte; les erreurs réseau standard n’impriment pas les
adresses des pairs.
