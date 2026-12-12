# Rapport d’audit défensif — Tâche 7

**Portée :** tests locaux du commit de travail suivant `4695f12`, incluant le
consensus, les transactions, le réseau P2P, la CLI et le mode portable.

## Résultats automatisés

La suite `cargo test -- --nocapture` couvre les tests unitaires, les tests
multi-nœuds et `tests/mega_audit_and_torture.rs`.

Résultat final : **28 tests unitaires, 4 tests méga-audit et 7 tests multi-nœuds
réussis**; les 3 tests JavaScript du SDK réussissent aussi. `cargo clippy
--all-targets -- -D warnings`, `cargo fmt --check`, le build Linux release et le
build croisé Windows GNU terminent sans erreur.

- ML-DSA-65 : une altération d’un bit du message, de la clé publique ou de la
  signature est rejetée.
- Double dépense : 100 transactions signées concurrentes portant le même nonce
  sont refusées; le mempool conserve uniquement la transaction initiale.
- Transactions concurrentes : 200 transactions de deux wallets sont acceptées,
  incluses dans deux blocs et confirmées avec des nonces séquentiels. Le mempool
  peut dépasser la limite de 128 transactions par bloc; celle-ci reste distincte
  de la limite bornée du mempool.
- Conservation des fonds : sur 124 blocs, 124 000 000 micro-ORN de récompenses
  moins 200 000 micro-ORN brûlés donnent exactement 123 800 000 micro-ORN, somme
  vérifiée des soldes persistés.
- Fast Sync : un nœud rejoint une chaîne de hauteur 121 avec un checkpoint à la
  hauteur 71 et seulement les 50 blocs complets récents; les racines d’état
  convergent ensuite après les transactions.
- Fork : après 40 blocs de branche, le nœud adopte la branche à travail cumulé
  supérieur et remet en mempool une transaction non incluse, qui est ensuite
  confirmée.
- Requêtes invalides : les montants négatifs, nuls, hors plage et débordants
  renvoient `400`; le processus reste disponible. Les blocs à faux `state_root`
  restent couverts par le test de validation de consensus.
- Résistance bornée : 2 048 entrées pseudo-aléatoires de taille limitée sont
  remises au décodeur de paquets; les limiteurs de découverte et de gossip sont
  exercés avec 10 000 tentatives, et le quota de transactions valide un lot de
  200 avant de bannir un flood au-delà de sa limite.
- Mode portable : le binaire Linux release est lancé sous l’utilisateur courant
  non privilégié (UID 1000), avec un environnement épuré, des répertoires isolés
  et un port API `0`. Il mine via l’API, synchronise un second nœud et confirme
  un transfert réel de bout en bout.

Les tests SDK valident les méthodes d’exploration existantes.

## Mode portable et permissions

Le nœud lie son API à `127.0.0.1`; le port `0` laisse le système choisir un port
libre et les ports non nuls inférieurs à 1024 sont refusés. Les fichiers sont
placés sous `--data-dir` (ou `orion-data` relativement au répertoire courant).
Sur Linux, le test vérifie les permissions `0700` du répertoire de données et
`0600` du wallet, du jeton API et de la clé d’identité. Un échec de restriction
des permissions est signalé sans interrompre le nœud. Sous Windows, les ACL
héritées du répertoire sont utilisées.

Le binaire Windows est compilé pour `x86_64-pc-windows-gnu`; son exécution n’est
pas vérifiée sur l’hôte Linux. Le test d’exécution du binaire portable est
conditionnel à l’OS hôte.

## Limites résiduelles

Ces tests ne prouvent pas une fiabilité ou une sûreté à 100 % et ne constituent
pas un audit indépendant. Le test de paquets exerce le décodeur et les limiteurs
locaux, pas un fuzzing prolongé du transport UDP sur Internet. Aucun sanitizer,
détecteur de fuite mémoire, test de partition de longue durée ou fuzzing
structurel avec `cargo-fuzz` n’a été exécuté. La découverte DHT publique,
l’interopérabilité entre plateformes et les ACL Windows n’ont pas été validées
sur un réseau/hôte Windows réel.

La réorganisation demeure bornée à la fenêtre de 50 blocs; le fast sync dépend
de l’engagement d’état publié par les pairs et ne permet pas de rejouer les
anciens corps de blocs élagués. Les performances observées dans ces scénarios
locaux ne prédisent ni la charge mondiale, ni la rentabilité du minage. Orion
reste expérimental et ne doit pas être présenté comme audité ou prêt à recevoir
des fonds réels.
