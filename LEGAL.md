# Informations légales et de confidentialité

Ce document décrit le logiciel Orion fourni dans ce dépôt. Il ne constitue
pas un avis juridique, une analyse de conformité ni une garantie quant au
statut d’un déploiement particulier. Les règles applicables dépendent notamment
des activités réellement exercées, des personnes impliquées et des pays
concernés. Consultez un conseil juridique et fiscal qualifié avant tout
lancement public ou usage impliquant une valeur réelle.

## Nature du logiciel

Orion est un logiciel libre d’infrastructure expérimentale pour une chaîne
pair-à-pair. Le code de ce dépôt ne configure pas de serveur maître, d’annuaire
Orion exploité par l’auteur, de service central de garde de fonds ni de
dispositif central d’émission. Les nœuds communiquent directement ou utilisent
des mécanismes de découverte ouverts, notamment mDNS et la DHT Mainline
publique. La disponibilité, la décentralisation effective et la connectivité
dépendent de la configuration et de l’activité des opérateurs; le code seul ne
garantit pas ces propriétés.

Le dépôt décrit du logiciel; il n’exploite pas, par le seul fait de sa
publication, un service central de garde ou d’échange pour les utilisateurs.
La publication du code ne permet toutefois pas de conclure à l’existence ou à
l’absence d’une offre au public de crypto-actifs au sens de MiCA, ni de
qualifier les activités d’un acteur qui émet, distribue, promeut ou exploite un
déploiement d’Orion.

## MiCA et réglementation financière

Le dépôt n’est pas une autorisation, un agrément, un conseil en investissement
ou une conclusion selon laquelle MiCA (règlement (UE) 2023/1114), les règles
françaises ou toute autre réglementation ne s’appliqueraient pas. Le statut
d’émetteur, d’offreur, de personne demandant l’admission à la négociation ou de
prestataire de services sur crypto-actifs (PSCA/CASP) ne peut pas être tranché
par une déclaration générale dans ce fichier. Il dépend des faits, du rôle de
chaque opérateur et de la mise en œuvre effective. Toute personne qui lance,
finance, promeut ou exploite un réseau ou un actif doit évaluer ses obligations
avec un professionnel compétent et, si nécessaire, les autorités concernées.

## Données et vie privée

Le code Orion ne met pas en place de télémétrie ni de serveur central de
collecte. `peers.json` conserve des NodeID cryptographiques, pas les adresses
IP des pairs; les logs réseau standards évitent d’afficher les adresses. Les
adresses réseau nécessaires au transport P2P peuvent toutefois être traitées en
mémoire, transmises aux pairs ou visibles par les opérateurs de l’infrastructure
réseau et de découverte. Le système d’exploitation, les logiciels tiers, les
pairs ou les services publics utilisés pour rejoindre une DHT peuvent appliquer
leurs propres journaux et politiques de conservation.

Un NodeID, une adresse de wallet, une transaction ou d’autres identifiants
peuvent constituer des données à caractère personnel selon le contexte et les
moyens d’identification disponibles. L’absence de persistance d’une adresse IP
par le code Orion ne suffit donc pas à établir une conformité RGPD. Les
opérateurs restent responsables de leurs propres traitements, informations,
mesures de sécurité, durées de conservation et réponses aux demandes des
personnes concernées.

Le wallet chiffré, le fichier `api.token`, l’état de chaîne et les NodeID connus
sont conservés localement dans le répertoire de données ou au chemin configuré.
Protégez le compte système, les sauvegardes, le mot de passe du wallet et le
jeton API. La sécurité des appareils, des sauvegardes et des services tiers
n’est pas assurée par ce logiciel.

## Responsabilité de l’utilisateur

Chaque utilisateur et opérateur agit sous sa propre responsabilité technique,
juridique, réglementaire et fiscale. Les versions actuelles sont
expérimentales, non auditées et ne doivent pas être considérées comme prêtes
pour recevoir ou conserver des fonds réels. L’auteur ne garantit ni la valeur,
ni la disponibilité, ni la sécurité, ni la conformité d’un actif ou d’un
déploiement fondé sur Orion.
