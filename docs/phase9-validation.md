# DataPlus · Vérification de la phase 9

La phase reste ouverte jusqu’à l’obtention des preuves obligatoires. Une étape ignorée, annulée ou indisponible ne constitue jamais une réussite.

## Lancer la validation sur GitHub

Le fichier [phase9-validation.yml](../.github/workflows/phase9-validation.yml) utilise deux machines virtuelles GitHub standard `ubuntu-24.04`. Aucun secret Supabase distant, serveur externe ou déploiement n’est requis. Les clés de test sont éphémères. Ne pas publier le journal brut de démarrage Supabase.

1. Après approbation du commit et du push, vérifier la révision à tester et le quota gratuit. Dans un dépôt privé, fixer un budget qui bloque les dépenses au-delà du quota inclus. Les autres workflows du dépôt ont leurs propres déclencheurs.
2. Dans un dépôt public, une demande de fusion ou un push sur `phase9/durable-revocation`, `phase9/validation-lab` ou `main` touchant les chemins surveillés lance la suite. Le déclenchement sur la branche dédiée permet une première validation avant toute fusion. Dans un dépôt privé, les exécutions automatiques de cette suite nécessitent la variable de dépôt `DATAPLUS_PHASE9_AUTO=true`. Pour la première demande de fusion privée, activer cette variable avant son ouverture uniquement si les dépenses sont bloquées.
3. Lorsque le fichier existe sur la branche par défaut, une exécution manuelle est disponible via **Actions → Phase 9 - durable WireGuard revocation → Run workflow**. Sélectionner la branche voulue. Ce déclenchement manuel lance les deux jobs même sans la variable.
4. Relever le SHA testé, le lien d’exécution, les résultats de chaque étape et les tests ignorés. Les deux jobs doivent avoir réellement tourné. Aucun job ne valide automatiquement la phase.

Le premier job vérifie la compilation, les compteurs web et le backend. Une première instance vide exécute [la répétition SQL](../scripts/phase9/rehearse-upgrade.sql) dans une transaction. Le test installe M1 à M6, insère des données fictives dans les neuf tables et mémorise chaque valeur. Il applique les quatre fichiers suivants, vérifie les données, les droits et l’absence d’identité de passerelle inventée pour l’ancien pair. Il revient au point de sauvegarde M6, refait les contrôles puis annule la transaction complète. Cette répétition ne restaure aucune sauvegarde distante.

Le job arrête cette première instance. Il démarre ensuite une instance Supabase isolée dans un répertoire neuf, compare ses dix versions appliquées avec le dépôt et exécute les assertions SQL protégées. Les tests d’intégration utilisent l’authentification, PostgreSQL et PostgREST locaux, puis le test natif vérifie le trafic. Le second job analyse Flutter et teste notamment la compatibilité des clés avec `wg pubkey`.

## Test natif avec deux appareils

La [documentation GitHub](https://docs.github.com/en/actions/reference/runners/github-hosted-runners) décrit l’accès à `sudo` sur les machines Ubuntu. Le [modèle d’isolation de WireGuard](https://www.wireguard.com/netns/) permet d’utiliser des espaces de noms réseau. L’image et le noyau fournis peuvent changer. Le test doit donc créer et interroger une vraie interface de type `wireguard` avant d’accepter le runner.

[Le laboratoire natif](../scripts/phase9/native.sh) crée trois espaces réseau temporaires, une passerelle et deux clients. Chaque client a sa propre clé et une liaison Ethernet virtuelle vers la passerelle. Il n’y a ni route par défaut, ni NAT, ni sortie Internet dans ces espaces. Seul le processus Node extérieur communique avec Supabase sur la boucle locale. Les scripts de passerelle sont copiés en changeant uniquement le répertoire des fichiers.

Les quatre observations obligatoires sont les suivantes.

1. A et B échangent des paquets ICMP avec `10.78.0.1`. Le pilote vérifie les routes, les clés, les échanges WireGuard et les compteurs bidirectionnels.
2. Un processus Node distinct quitte volontairement au moment de la première attestation, après le retrait réel de A. SQL doit encore indiquer `revoking`. Une nouvelle session et le réenregistrement sont refusés. A ne reçoit aucune réponse et B doit toujours communiquer.
3. Un autre gestionnaire reprend la file après expiration du bail réel de 90 secondes. Il ne modifie ni l’heure ni le bail en SQL. L’appareil A est révoqué, sa session est arrêtée, B reste actif.
4. L’interface de la passerelle est supprimée puis recréée avec sa clé initiale. Le test met de côté le marqueur local de révocation pour reproduire des fichiers périmés. L’interface doit d’abord être vide. Après consultation de SQL, seule B revient. Les deux clients retentent une connexion avec leurs clés d’origine. A reste absent et bloqué, B reçoit les réponses.

Un échec de commande ou une route manquante ne prouve pas un blocage. Si les espaces réseau ou WireGuard sont indisponibles, l’étape native échoue. Ne pas désactiver les contrôles du runner.

## Répéter dans un Cloud Linux isolé

Utiliser depuis la racine du dépôt une machine de test sans données réelles, Node 24, Supabase CLI 3.6.0, Python 3, `psql`, Bash et les outils indiqués par le workflow. La file de révocation est globale à une base. Elle doit être réservée à ce test, sans autre worker. La suite crée des comptes et consomme des réservations IP.

```bash
set -euo pipefail
export SUPABASE_EXPERIMENTAL_STACK_ENABLED=1 DO_NOT_TRACK=1
export PHASE9_STACK="$(mktemp -d)"
trap '(cd "$PHASE9_STACK" && supabase stop)' EXIT
npm ci
npm run build
npm run test:backend
bash scripts/phase9/start-local.sh
python3 scripts/phase9/verify-sql.py
npm run test:phase9:local -- "$PHASE9_STACK"
bash scripts/phase9/native.sh
```

Sur une machine sans capacités réseau administratives, utiliser **séparément** `bash scripts/phase9/userspace.sh` à la dernière étape pour produire une preuve en espace utilisateur. Il faut Go 1.23.1 ou plus récent, GCC, Make, les en-têtes Linux, curl, xz et les utilitaires GNU. Le script vérifie la somme SHA-256 de l’archive source de `wg`. La variable facultative `WG_TOOLS_ARCHIVE` accepte une copie locale de cette archive. Trois instances de `wireguard-go` échangent de vrais paquets chiffrés en mémoire, sans interface noyau ni écoute UDP. Les métadonnées de la commande `ip` sont simulées. Ce résultat est indépendant du passage natif obligatoire.

## Windows et WSL2 sur les machines GitHub temporaires

La branche `phase9/validation-lab` porte deux essais distincts sur `windows-2025`. Les deux exigent un véritable noyau WSL2 et la création d’une interface WireGuard. L’absence de virtualisation fait échouer le test.

- [Compatibilité Windows](../.github/workflows/phase9-wsl.yml) lance le client Dart, vérifie les entrées et les fichiers protégés, puis lance le test des deux pairs avec le vrai adaptateur Windows. Le lanceur vérifie les totaux de trois tests Flutter et un test Node. Les appels passent les arguments à WSL avec `--exec` pour que le shell de connexion ne développe pas les paramètres destinés au script Bash.
- [Trafic Windows](../.github/workflows/phase9-wsl-traffic.yml) utilise deux distributions jetables sur le même hôte. Une contient uniquement Supabase local, l’autre héberge la passerelle et les deux clients virtuels dans trois espaces réseau sans route par défaut. Le pilote Node Windows contrôle les scripts par `wsl.exe`. Il interrompt un processus pendant la révocation, vérifie les effets SQL et réseau avant et après expiration du bail et redémarre la distribution de la passerelle. Il exige la même identité serveur, une nouvelle négociation de B et le refus de A malgré la perte du marqueur local. Le contrôle des paquets s’effectue dans WSL. Le passage d’un téléphone sur le Wi-Fi du PC et le redémarrage d’un serveur HTTP Windows restent des vérifications distinctes.

Les scripts de démarrage et de redémarrage des distributions sont réservés à la machine GitHub jetable. Ne pas les utiliser sur un PC personnel.

## Vérifications réservées à Windows et WSL

Une machine de test Windows 11 distincte et suffisamment équipée peut effectuer ces contrôles. Le PC personnel de 4 Go n’est pas nécessaire. Utiliser une distribution WSL Ubuntu vide et dédiée, sans clé ni tunnel réel. Ne pas lancer les tests sur une passerelle utilisée par quelqu’un.

| Vérification | Ce qu’il faut constater |
| --- | --- |
| `npm run check:wg-physical-readiness` | Windows reconnaît `wsl.exe`, Ubuntu et les outils WireGuard. Vérifier que le laboratoire est vide avant la suite. |
| `npm run test:wsl-device-peers` | Traduction des chemins Windows vers `/mnt/…`, démarrage via `wsl.exe`, droits des fichiers, gestion indépendante des deux pairs et absence de restauration depuis les seuls fichiers. |
| Tests Flutter spécifiques à WSL | Depuis `mobile`, activer dans une session PowerShell de test `DATAPLUS_RUN_WSL_WIREGUARD_TEST`, `DATAPLUS_RUN_WSL_STDIN_DIAGNOSTIC` et `DATAPLUS_RUN_WSL_FILE_TEST` à `1`. Lancer `flutter test test/wireguard_key_generator_wsl_integration_test.dart`. Vérifier les trois résultats, la fermeture de l’entrée standard et la gestion des fichiers protégés. |
| Cycle complet Windows | Avec un backend local de test, interrompre le processus Windows pendant une révocation. Vérifier la libération du verrou WSL, le redémarrage de la distribution et de l’API, la conservation de la clé serveur, l’inventaire et le trafic des deux appareils. Vérifier aussi la connectivité à travers le pare-feu et le réseau virtuel Windows sans les désactiver. |

Le test Linux ne couvre ni les redirections de flux Windows, ni les chemins sur les lecteurs Windows, ni le cycle de vie de WSL. Les deux appareils du laboratoire sont virtuels. Un test avec des téléphones physiques constitue une preuve distincte.

La [procédure Staging](phase9-staging.md) ne fait partie d’aucun workflow automatique.

### Rejouer les quatre tests Windows dans une machine de test dédiée

Sur Windows x64, utiliser une copie neuve du dépôt, Node 24, Flutter 3.44.4 et une
distribution Ubuntu WSL2 réservée à ce test. Installer au préalable Bash, util-linux,
iproute2 et wireguard-tools dans Ubuntu. Ne lancer ni le backend ni une passerelle
sur cette machine pendant le test. Depuis la racine du dépôt dans PowerShell, lancer
`npm ci`, puis `node scripts/phase9/windows-wsl.mjs --isolated-lab`.

La commande vérifie le noyau, les outils et l’absence de laboratoire préexistant,
puis crée une interface de contrôle dans un espace réseau temporaire. Elle exécute
les trois tests Flutter de compatibilité WSL et le test Node des deux pairs.
Exiger trois réussites Flutter et une Node, sans test ignoré. Le laboratoire laisse
son identité serveur dans la distribution jetable. Ne jamais supprimer un ancien
dossier pour faire passer ce contrôle. Une seconde exécution exige un laboratoire
neuf. Le scénario complet avec redémarrage de WSL et trafic reste distinct.

### Clients et révocation

Le web consulte `GET /api/v1/capabilities`. Si le module des pairs est désactivé ou
inconnu, le registre reste lisible et l’interface signale que la révocation durable
est indisponible. L’API Supabase refuse alors la révocation avec HTTP 503 et le code
`revocation_unavailable`. Lorsque le module est actif, la saga vérifie la passerelle
avant la confirmation SQL. Le client mobile attend une confirmation datée du bon
compte et du bon appareil avant d’effacer la clé. Les écrans de laboratoire ignorent
les réponses devenues obsolètes après un changement de compte ou d’appareil.

### APK de contrôle

Le workflow `phase9-android.yml` produit un APK debug sans paramètres de connexion,
sous l’identifiant distinct `com.dataplus.dataplus_mobile.phase9`. Il vérifie la
signature de test et les déclarations Android du service VPN et d’accès réseau.
Le premier écran doit indiquer que la configuration manque. Cette compilation ne
valide ni le consentement VPN Android, ni un tunnel physique, ni une signature de
publication. Les deux APK issus de builds debug distincts peuvent avoir des
signatures différentes. Ne pas écraser une application contenant des clés.

Depuis la branche de validation, un émulateur Android 14 vide installe cet APK sans remplacer une autre application. Le test impose deux démarrages à froid et vérifie à chaque fois que le bon paquet est au premier plan et que le titre « Configuration requise » est visible. La capture d’écran temporaire reste dans la machine de test et ne concerne aucun téléphone personnel.

### Essai USB isolé du tunnel Android

Le [workflow Android USB](../.github/workflows/phase9-usb.yml) construit une copie temporaire sous le nom DataPlus USB et l’identifiant `com.dataplus.dataplus_mobile.usblab`. Le démarrage sur émulateur s’arrête au premier écran, avant le consentement VPN. Le [workflow passerelle](../.github/workflows/phase9-usb-gateway.yml) teste séparément deux pairs WireGuard, les refus de paquets et le lancement du binaire Windows. Ces contrôles automatiques ne prouvent pas le fonctionnement du VPN d’un téléphone physique.

Pour l’essai physique, vérifier l’accord du propriétaire et l’absence d’autre VPN actif. Utiliser un PC de confiance, le câble USB et le lanceur correspondant aux empreintes des deux binaires. Laisser le téléphone déverrouillé et l’application ouverte. Le propriétaire doit pouvoir refuser la demande VPN Android. Aucune configuration Supabase, aucun privilège administrateur et aucune route Internet ne sont nécessaires.

Le lanceur crée une redirection ADB temporaire vers un serveur éphémère sur la boucle locale du PC. Le VPN concerne uniquement l’application de test et l’adresse `10.78.0.1/32`. Le serveur en mémoire répond au message de test, vérifie le handshake et les compteurs, puis retire le pair. Il doit observer au moins trois trames distinctes sans livraison après retrait. Le client vérifie l’absence de réponse et confirme l’arrêt du VPN et la suppression de la clé de test. En cas d’interruption, vérifier l’arrêt de DataPlus USB dans les réglages Android et débrancher le câble. Garder uniquement le rapport sans identifiant, jamais les clés ni les journaux Android bruts.

Un succès physique de ce test démontre un échange et une coupure dans ce laboratoire. L’authentification, la révocation durable avec la base et la passerelle de l’application principale, les quotas et la validation de Staging restent des contrôles distincts.
