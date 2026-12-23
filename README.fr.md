# NFS2ROOT Check, un original OVIA

## OVIA Inc Studio Lab

OVIA est un studio et un laboratoire qui conçoit, construit et exploite la technologie pour tout le monde, dans tout domaine : des systèmes qui répondent, apprennent, créent, immergent, sécurisent et durent, le tout géré de bout en bout.

Ce dépôt contient le vérificateur NFS2ROOT, construit par OVIA à partir de la veille CVE : un vérificateur local et hors ligne pour CVE-2026-99362, l'écriture hors limites dans le tas, pré-authentification, dans le serveur NFS du noyau Linux, notée 9.8. Trois modes couvrent le parc, une lecture locale, des options d'instance unique, et un inventaire fourni par l'opérateur, et rien de ce qui est fourni au vérificateur ne quitte la machine.

Ce vérificateur est la porte d'entrée gratuite. La couverture de parc sous licence, avec des versions mises à jour et un triage sur un parc complet, est la couche payante qui se trouve derrière.

## Histoire

NFS2ROOT corrompt la mémoire du noyau avant toute authentification, depuis tout client qui peut atteindre TCP 2049, et un interpréteur de commandes racine à distance a été démontré pendant que l'exploit reste privé. Une faille de noyau pré-authentification sur un service de fichiers présent dans presque chaque parc est la définition même d'une question de flotte, donc le vérificateur a été construit pour y répondre à l'échelle du parc à partir de faits fournis par l'opérateur, sans jamais toucher le réseau.

# Vérificateur NFS2ROOT, CVE-2026-99362

Un vérificateur local et hors ligne pour CVE-2026-99362, surnommée
**NFS2ROOT** : une écriture hors limites dans le tas, pré-authentification,
dans le serveur NFS du noyau Linux (nfsd), CVSS **9.8** selon la fiche du CNA
du noyau Linux (Red Hat note la faille 9.4). Python 3, bibliothèque standard
uniquement.

**Local uniquement par conception.** Les outils cyber s'exécutent sur le parc
client lui-même, et le vérificateur ne fait aucun appel réseau d'aucune sorte
et ne lance jamais d'interpréteur : aucun sondage, aucune récupération, aucun
balayage. Trois modes couvrent le parc : `--local` lit la machine sur
laquelle le vérificateur s'exécute, les options d'instance unique prennent
les faits fournis par l'opérateur, et le mode inventaire lit un fichier
JSON/CSV fourni par l'opérateur. Rien de ce qui est fourni au vérificateur ne
quitte la machine.

## La faille

- Détail : le bogue se situe dans le cache de réponses SEQUENCE de NFSv4.1/4.2,
  dans `fs/nfsd`. Un client qui peut atteindre TCP 2049 peut corrompre la
  mémoire du noyau **avant toute authentification**. OpenSec a démontré un
  interpréteur de commandes racine à distance ; l'exploit reste privé.
- Introduite dans Linux **3.16** (2014) par le commit `47ee52986472`.
- Trouvée indépendamment par le harnais Antara d'OpenSec et par Jérémy Jean
  de l'ANSSI, auteur du correctif en amont "nfsd: preflight SEQUENCE replies
  before accepting a slot".
- Publiée les 19 et 20 novembre 2026.
- État au 27 novembre 2026 : **aucun code d'exploit public et aucune
  exploitation confirmée dans la nature** ne figurent au dossier. Les
  rapports du vérificateur ne prétendent jamais davantage.
- Note de chasse : les tentatives d'exploitation peuvent laisser des
  avertissements noyau `nfsd4_check_resp_size` dans les journaux. L'attaque
  elle-même est du NFS valide au regard du protocole, sans signature réseau,
  donc la chasse dans les journaux est une piste, jamais une preuve que tout
  est propre.

L'exposition exige les quatre conditions à la fois :

1. Un noyau dans la plage affectée (3.16 ou ultérieur, en dessous du
   correctif de branche, sans correctif de distribution).
2. nfsd en cours d'exécution.
3. NFSv4.1 ou NFSv4.2 activé (tous deux activés par défaut).
4. TCP 2049 joignable depuis un réseau non fiable.

## Versions corrigées et règle de rétroportage des distributions

Versions corrigées en amont selon la fiche CVE :

| Branche | Corrigée à |
|---|---|
| 5.10 | 5.10.275 |
| 5.15 | 5.15.226 |
| 6.1 | 6.1.193 |
| 6.6 | 6.6.163 |
| 6.12 | 6.12.117 |
| 6.18 | 6.18.61 |
| 7.3 | 7.3.2 |
| mainline | 7.4-rc1 et versions ultérieures |

Un noyau à la version corrigée ou au-delà **pour la branche utilisée** compte
comme corrigé. Une branche sans version corrigée sur la liste (par exemple
6.17) renvoie UNKNOWN-NEEDS-MANUAL-CHECK depuis la logique de version :
jamais un verdict deviné.

**Les noyaux de distribution brisent la comparaison de versions simple.**
Les distributions portent le correctif sous des chaînes de version de
distribution qui peuvent se situer en dessous du correctif en amont. Exemples
documentés :

- Debian a livré le correctif dans `6.1.192-3`, en dessous de l'amont 6.1.193.
- Paquet corrigé Debian 13 : `6.12.117-1`.
- RHEL 8 corrigé dans `kernel-4.18.0-553.190.1.el8_10`, même si 4.18 se situe
  bien en dessous de chaque version corrigée en amont.

Le vérificateur prend donc une entrée `distro_fix` (true / false /
unknown) : une assertion de l'opérateur selon laquelle la mise à jour du
noyau de distribution installée liste CVE-2026-99362 comme corrigée. Une
valeur `true` supplante la logique de version et renvoie PATCHED-PER-DISTRO,
la sortie énonçant clairement que le verdict repose sur l'avis de la
distribution, et non sur la chaîne de version.

## Utilisation

Mode local, la machine sur laquelle le vérificateur s'exécute :

```bash
python3 nfs2root_check.py --local
python3 nfs2root_check.py --local --json
```

Le mode local lit la version du noyau depuis `platform.uname()`, les
versions NFS activées depuis `/proc/fs/nfsd/versions`, et la présence de nfsd
depuis `/proc/modules` et `/sys/module/nfsd` : des fichiers uniquement. Les
sources manquantes ou illisibles dégradent le fait correspondant à inconnu et
ne font jamais échouer l'exécution. La joignabilité ne peut pas être établie
depuis l'hôte sans sondage, et le vérificateur ne sonde jamais, donc le mode
local signale la joignabilité comme inconnue : une exécution locale peut
renvoyer AT RISK ou UNKNOWN sur un hôte de service non corrigé, et
l'opérateur confirme la joignabilité à la main.

Mode instance unique, faits tirés des options :

```bash
python3 nfs2root_check.py --kernel 6.1.150 --nfsd true --nfs-versions 4.0,4.1,4.2 --reachability untrusted --name nfs-gateway-01
python3 nfs2root_check.py --kernel 6.1.192-3 --nfsd true --nfs-versions 4.1,4.2 --reachability untrusted --distro-fix true
python3 nfs2root_check.py --kernel 6.1.193 --nfsd true
```

Options : `--kernel` (chaîne du noyau en cours d'exécution ; les suffixes de
distribution comme `6.1.192-3` ou `4.18.0-553.190.1.el8_10` sont analysés
jusqu'à la base en amont), `--nfsd` (`true` / `false` / `unknown`),
`--nfs-versions` (par exemple `4.0,4.1,4.2`, ou `unknown`), `--reachability`
(`untrusted` / `trusted-only` / `localhost` / `unknown`), `--distro-fix`
(`true` / `false` / `unknown`), `--name` (étiquette de l'hôte), `--json`
(sortie lisible par machine).

Mode inventaire, un fichier JSON ou CSV fourni par l'opérateur :

```bash
python3 nfs2root_check.py --inventory samples/exposed-inventory.json
python3 nfs2root_check.py --inventory samples/exposed-inventory.csv
python3 nfs2root_check.py --inventory samples/patched-inventory.json
```

La forme JSON est une liste d'objets d'hôte, ou un objet avec une liste
`instances`. La forme CSV prend une ligne d'en-tête ; la cellule
`nfs_versions` sépare les versions par `;` (par exemple `4.0;4.1;4.2`). Clés
reconnues : `name`, `kernel_version` (alias `kernel`, `version`),
`nfsd_running` (alias `nfsd`), `nfs_versions` (alias `versions`),
`port_reachable` (alias `reachability`, `exposure`), `distro_fix`. Les
valeurs à trois états acceptent les booléens et les formes habituelles
(`true/yes/enabled`, `false/no/disabled`, `unknown`) ; tout ce qui n'est pas
reconnu compte comme inconnu, jamais comme faux.

Codes de sortie : `1` quand un hôte vérifié renvoie EXPOSED, `0` quand aucun
ne le fait, `2` en cas d'erreur d'utilisation ou d'entrée.

## Verdicts

| État du noyau | nfsd | NFS 4.1/4.2 | Joignabilité | Verdict |
|---|---|---|---|---|
| À la correction de branche ou au-delà, ou 7.4+ | quelconque | quelconque | quelconque | PATCHED |
| En dessous de la correction, distro_fix true | quelconque | quelconque | quelconque | PATCHED-PER-DISTRO |
| En dessous de 3.16 | quelconque | quelconque | quelconque | NOT AFFECTED |
| Affecté, non corrigé | non en cours | quelconque | quelconque | NOT EXPOSED VIA THIS PATH |
| Affecté, non corrigé | en cours | aucun activé | quelconque | NOT EXPOSED VIA THIS PATH |
| Affecté, non corrigé | en cours | activé | untrusted | EXPOSED |
| Affecté, non corrigé | en cours | activé | trusted-only / localhost / unknown | AT RISK |
| Branche non listée, non analysable, ou nfsd/versions inconnus sur un noyau non corrigé | -- | -- | -- | UNKNOWN-NEEDS-MANUAL-CHECK |

AT RISK ne se lit jamais comme propre : le noyau reste non corrigé et nfsd
sert 4.1/4.2, donc le correctif reste requis même là où la joignabilité
semble bornée aujourd'hui.

Correction jointe aux verdicts exposé et à risque :

- **Correctif principal :** installer le noyau corrigé (la correction de
  branche en amont, ou la mise à jour de distribution dont l'avis liste
  CVE-2026-99362) et **redémarrer**. Un paquet corrigé qui n'a jamais été
  démarré ne protège rien.
- **Mesure provisoire 1 :** désactiver NFSv4.1 et NFSv4.2 dans la
  configuration nfsd et redémarrer nfsd. Le coût est réel : pNFS et les
  fonctions 4.1/4.2 associées sont perdues pendant que la mesure provisoire
  tient.
- **Mesure provisoire 2 :** restreindre TCP 2049 aux réseaux de confiance.
- **Chasse :** chercher dans les journaux du noyau les avertissements
  `nfsd4_check_resp_size`, comme piste sur des tentatives passées.

## Limites

- **La logique de version ne couvre que les branches listées.** La fiche CVE
  nomme des versions corrigées pour 5.10, 5.15, 6.1, 6.6, 6.12, 6.18, 7.3, et
  mainline 7.4+. Toute autre branche renvoie UNKNOWN depuis la logique de
  version, par conception. La voie de l'avis de distribution (`distro_fix`)
  est le chemin prévu pour ces branches, et pour les noyaux de distribution
  en général.
- **Le verdict distro_fix est une assertion de l'opérateur.** Le vérificateur
  ne peut pas lire les avis de distribution hors ligne, donc
  PATCHED-PER-DISTRO vaut exactement ce que vaut l'avis que l'opérateur a
  consulté. Garder l'avis au dossier.
- **Le mode local voit la présence, pas les fichiers de configuration.** La
  présence de nfsd provient de signaux `/proc` et `/sys` ; un noyau avec nfsd
  intégré, servant sous des montages inhabituels, peut déjouer un signal. Les
  sources des faits s'impriment avec chaque verdict local pour que
  l'opérateur puisse juger. La joignabilité se dégrade toujours à inconnue en
  mode local.
- **Faits fournis uniquement en modes options et inventaire.** Un fait erroné
  produit un verdict erroné, sans aucun moyen pour le vérificateur de
  repérer l'erreur.
- **Un verdict corrigé couvre la chaîne du noyau en cours d'exécution telle
  qu'analysée.** Les suffixes de distribution sont retirés jusqu'à la base en
  amont avant comparaison ; un noyau de distribution dont la base s'analyse
  en dessous de la correction de branche et qui ne porte aucun correctif de
  distribution affirmé renvoie les verdicts non corrigés, ce qui est la
  direction sûre et la raison d'être de l'entrée `distro_fix`.
- **Aucune affirmation d'exploitation.** Aucun code d'exploit public et
  aucune exploitation confirmée dans la nature ne figurent au dossier au 27
  novembre 2026, et aucune sortie du vérificateur ne suggère le contraire.

## Tests

Les tests unitaires hors ligne couvrent la matrice des verdicts (exposé, à
risque sur chaque joignabilité bornée, non exposé sur les deux barrières, non
affecté, corrigé, corrigé par distribution, inconnu sur chaque fait
manquant), la comparaison de branches, y compris 6.1.192 contre 6.1.193,
l'analyse des suffixes de distribution, y compris les chaînes de style RHEL,
la suppléance distro_fix, le mode local contre des sources proc fictives et
réelles, y compris le comportement dégradé sans `/proc/fs/nfsd`, le mode
inventaire en JSON et en CSV contre les fichiers d'exemple, les codes de
sortie de l'interface en ligne de commande, et des tests de garde confirmant
qu'aucun module réseau ou de processus n'apparaît dans le code source du
vérificateur et que l'en-tête de licence OVIA-direct tient au sommet :

```bash
python3 -m unittest test_nfs2root_check -v
```

## Sources

- OpenSec, avis NFS2ROOT (CVE-2026-99362) : https://opensec.in/blog/nfs2root-cve-2026-99362
- NVD, CVE-2026-99362 : https://nvd.nist.gov/vuln/detail/CVE-2026-99362
- Fiche CVE (CNA du noyau Linux), CVE-2026-99362 : https://www.cve.org/CVERecord?id=CVE-2026-99362

Des questions ?

Licence : gratuit à exécuter et à lire. Toute personne peut télécharger, exécuter et lire cet outil, y compris au sein d'une entreprise, sans frais. La redistribution, la revente, l'hébergement en tant que service et l'intégration dans un produit payant requièrent une licence écrite d'OVIA. La couverture de parc sous licence, les versions mises à jour et le triage sur l'ensemble d'un parc sont payants. Copyright OVIA. Tous les autres droits réservés.
