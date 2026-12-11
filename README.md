# Orion (ORN) — nœud expérimental

Orion est un prototype Rust d’une chaîne à comptes avec signatures
post-quantiques ML-DSA-65, preuve de travail BLAKE3, API REST et propagation
gossip iroh. **Ce logiciel n’est pas un mainnet audité : n’y envoyez pas de
fonds réels.** Le protocole V2 est expérimental; synchronisation, découverte,
engagement d’état et gouvernance ne sont pas finalisés.

## Protocole V2 expérimental

V2 utilise un nouvel identifiant de chaîne et de nouveaux domaines de hachage.
Les données V1 ne sont pas migrées. Sauvegardez-les séparément puis utilisez un
nouveau répertoire de données avant le premier démarrage V2. Les blocs canoniques
sont archivés dans `blocks.jsonl` et rejoués depuis genesis au démarrage; les
50 blocs récents restent dans `blocks_window.json`. L’archive croît sans limite
et il n’y a pas encore de synchronisation P2P automatique.

## Compilation et démarrage

Prérequis : Rust stable récent et un compilateur C (PQClean compile du code
natif).

```sh
cargo test
cargo build --release
./target/release/orion-node --threads 1
```

Le nœud crée `wallet.json` chiffré à côté de l’exécutable, affiche l’adresse,
utilise `orion-data/` pour la chaîne et démarre le minage par défaut. Au premier
lancement, définissez `ORION_WALLET_PASS` ou saisissez un mot de passe à
l’invite. Un mot de passe vide (Entrée) conserve le démarrage sans saisie, mais
ne protège pas réellement le wallet contre une personne ayant accès au fichier.
La clé est dérivée avec Argon2id puis BLAKE3 et le fichier est authentifié et
chiffré avec AES-256-GCM. Le mot de passe choisi doit être fourni à chaque
lancement. En l’absence de terminal interactif, le nœud utilise le mode vide;
définissez `ORION_WALLET_PASS` pour déverrouiller un wallet protégé. L’API est
strictement limitée à `127.0.0.1:8080`. `--no-mine` désactive le minage;
`--threads N` définit le nombre de workers. Le NodeID iroh est stable et sa clé
est conservée dans `orion-data/node-secret.key`.

Pour rejoindre un réseau existant, passez au moins un NodeID affiché par un
nœud déjà connecté :

```sh
./target/release/orion-node --peer <NODE_ID>
```

Le binaire Windows précompilé est `orion.exe`; lancez-le dans PowerShell avec
`.\orion.exe --threads 1`. Le binaire Linux précompilé est `orion-linux`;
utilisez `./orion-linux --threads 1`.

Sans pair d’amorçage connu, iroh ne peut pas découvrir spontanément ce réseau.
Le NAT traversal peut utiliser les relais configurés par iroh; leur disponibilité
n’est pas garantie gratuitement ni sans connexion Internet.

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

La chaîne rejoue son archive locale et comporte un choix de branche par travail
cumulé, mais les pairs ne synchronisent pas encore automatiquement les blocs.
Il n’existe pas de snapshot avec preuve d’état, de découverte mDNS ou de
bootstrap public exploité. `peers.json` et le gossip sont des mécanismes
expérimentaux, pas une garantie de disponibilité ou de convergence. Une
compilation réussie ne certifie pas la sécurité du consensus ni l’aptitude à
recevoir des fonds. Voir
[la conception et les critères de lancement](docs/production-architecture.md).
