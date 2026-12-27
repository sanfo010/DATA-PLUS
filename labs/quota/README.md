# Comptabilisation du tunnel en laboratoire

Cette expérience suit les sections 6 et 10 de l’architecture réseau. Elle part de la référence de phase 9 et ne valide aucune phase ultérieure. Elle utilise un cluster PostgreSQL jetable, sans écoute TCP. Aucun accès aux tables Supabase ou à un portefeuille réel. Le SQL de ce dossier reste hors de la liste des dix migrations. Ne jamais le copier dans le SQL Editor.

## Essais

Depuis la racine avec Node 24, npm ci, PostgreSQL 16 ou 17 avec pg_config et un compte Linux non privilégié, lancer une des commandes suivantes.

```bash
bash labs/quota/check.sh
bash labs/quota/check.sh --userspace
bash labs/quota/check.sh --native
```

La première exécute les tests SQL et de lecture, avec redémarrage du serveur. La deuxième ajoute le laboratoire wireguard-go en mémoire de la phase 9 avec Go, make et un compilateur C. La dernière est réservée à une VM Linux dédiée avec sudo, iproute2, ping, nftables et WireGuard noyau. Chaque scénario ouvre trois espaces réseau sans route Internet et les ferme en sortie. Les chemins habituels sans option des deux lanceurs de phase 9 restent inchangés.

## Contrat expérimental

* Un propriétaire de test fournit uniquement les crédits synthétiques. Le contrôleur lie la réserve au compte, à la session, aux empreintes du serveur et du pair, à la génération et aux deux compteurs de départ. La base sérialise les réservations du compte et interdit deux sessions simultanées pour une clé.
* Le lecteur local mesure les compteurs RX et TX de la passerelle. La convention d’essai additionne les deux sens en octets de tunnel, négociation comprise selon le compteur. Les nombres sont transmis sous forme décimale exacte. Les crédits historiques en Mo, la démonstration web et les octets utiles d’une application restent distincts.
* Chaque événement a un UUID unique par session et un numéro consécutif. Le verrou de session protège le calcul, le journal et le portefeuille dans une seule transaction. Un rejeu exact renvoie la décision actuelle. Un identifiant réutilisé avec un autre contenu est rejeté. La base conserve le dépassement sans débiter au-delà de la réserve. Le solde disponible vaut crédit initial moins réserve restante moins octets débités.
* Un arrêt persistant bloque la réutilisation du pair. Le lecteur relit la décision puis l’identité de la passerelle et ses pairs, retire le pair de cette interface éphémère et en vérifie l’absence avant de libérer le reliquat. Une erreur laisse l’opération en attente. L’essai du second client interrompt volontairement le traitement immédiatement après le retrait. Le reliquat reste réservé jusqu’à une nouvelle lecture de la liste des pairs. La répétition de la clôture laisse le solde inchangé. La clôture ne modifie aucun appareil DataPlus.

## Plafond IP local en mode natif

Le deuxième scénario utilise de nouvelles clés et un nouvel espace réseau. Il charge une table nftables dans la passerelle de test avant d’activer WireGuard. Les adresses /32 des pairs identifient deux compteurs de quota indépendants. Chaque quota couvre les deux sens. Les paquets du tunnel non attribués et tout transfert entre interfaces sont bloqués. Aucune règle ne vise l’hôte qui lance le test.

Le plafond de A vaut 350 octets IP. Deux requêtes et deux réponses de 84 octets consomment 336 octets. Les 14 octets restants ne permettent plus de transmettre le paquet suivant. Le test exige le rejet de 20 paquets supplémentaires, vérifie que B communique, puis coupe et relève les trois interfaces. Les deux pairs doivent rester configurés, les deux essais suivants de A doivent être refusés et B doit encore communiquer. Les compteurs de rejet prouvent que les requêtes sont bien arrivées à la passerelle.

Les octets IP incluent les en-têtes IP et ICMP. Ils excluent le transport chiffré et les échanges de clés. Les tentatives refusées peuvent augmenter le compteur interne du quota. Seuls les compteurs placés **après** la règle de quota mesurent le trafic accepté. Ce scénario débite uniquement les portefeuilles fictifs du laboratoire, en octets IP acceptés. Un arrêt des interfaces conserve la table en mémoire. Un redémarrage complet de la machine ou une perte des règles impose de reconstruire un solde vérifié avant de réouvrir le tunnel.

## Limites et suite

Le pilote de test est seul à écrire sur cette interface. Dans le premier scénario, les deux clients sont interrogés après un premier échange pour mesurer le dépassement. Une coupure à l’octet exact ne peut pas être garantie ainsi. L’essai mesure le dépassement **au dernier relevé**, sans mesurer les paquets éventuels entre celui-ci et le retrait. Le stockage des compteurs après un redémarrage PostgreSQL est testé. Un changement de génération réseau ou une baisse des compteurs est refusé et demande un rapprochement. Le redémarrage réseau ne doit jamais réinitialiser un solde.

Avant tout raccordement, prévoir un verrou de passerelle partagé avec la saga de révocation, une identité de génération fiable, une limite côté passerelle avec expiration locale si le contrôleur est indisponible, la persistance des relevés non livrés et une dernière mesure après blocage. Le rôle de mesure est une frontière de confiance. Une fonction SQL seule ne prouve aucune absence physique. Aucun téléphone ni navigateur ne doit obtenir cette identité. Le webhook et l’API existants ne sont pas raccordés. Définir la politique commerciale et le traitement des écarts avant tout débit réel.

## Reprendre un relevé interrompu

Dans ce laboratoire à un seul processus de collecte, `measure` enregistre le relevé avant son premier envoi. Le journal garde le même identifiant d’événement, les compteurs, le numéro de séquence, la session, la génération et les empreintes des clés publiques. Il ne contient aucune clé WireGuard.

En cas de doute sur la livraison, le contrôleur doit reprendre la même session et la même séquence avec `await resumeMeasurement(binding, seq)()` avant toute nouvelle mesure. La base reconnaît un événement déjà traité et renvoie la décision actuelle. Une autre génération, une autre clé, un contenu incompatible ou un fichier illisible bloque la reprise. En cas d’échec, conserver le dossier et examiner l’état du laboratoire avant de poursuivre.

Le journal utilise le répertoire privé du cluster, avec des fichiers locaux en mode 0600. La somme de contrôle détecte les altérations accidentelles. Elle suppose un répertoire de confiance. Les tests interrompent le producteur avant l’envoi puis après validation en base. Ils vérifient également le débit suivant et la restitution du solde. Le scénario suppose que le dossier et les paramètres de session restent disponibles. Le script de test supprime le dossier à sa sortie. La reprise après perte du disque ou redémarrage complet de la machine reste hors périmètre.

## Vérifications des lots 1 et 2

Le test de concurrence attend que deux connexions SQL distinctes soient bloquées, directement ou en chaîne, sur une ligne verrouillée par une troisième connexion. Il vérifie successivement deux réservations en concurrence, deux envois du même relevé et deux clôtures. Chaque étape échoue si les connexions ne se chevauchent pas.

Le scénario natif avec plafond IP utilise des portefeuilles dédiés. Il réserve exactement le plafond de chaque appareil avant d’activer son client. Le relevé vérifie la clé de la passerelle et le lien entre clé du pair et adresse /32 avant et après la lecture. L’empreinte de la source inclut le mode de mesure IP et l’adresse afin de distinguer les mesures IP des compteurs bruts du tunnel. Les deux expériences utilisent des sessions séparées.

Après le redémarrage des interfaces, le test bloque les deux sens du trafic dans la passerelle isolée avant le dernier relevé. Il réessaie chaque envoi puis vérifie la disparition des pairs avant de restituer le reliquat. Les résultats attendus sont 336 octets débités pour A, 14 restitués, 1 848 refusés sans débit et 1 008 débités pour B. Ces chiffres correspondent aux paquets du scénario de test.

Ce laboratoire suppose une seule passerelle, des règles et des adresses fixes, un seul contrôleur et une table nftables conservée. Une réservation SQL seule ne bloque aucun paquet. Un déploiement sur une passerelle partagée nécessiterait notamment une exclusion des contrôleurs concurrents et une reprise sûre après disparition des compteurs.
