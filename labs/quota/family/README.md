# DataPlus 10.21 — Reprise pendant un transfert et retour au direct

Ce laboratoire associe un registre SQLite temporaire aux mesures de deux clients WireGuard dans des espaces réseau anonymes. Il ne modifie ni les interfaces du foyer ni une base distante. Les adresses et les identités sont fictives. Aucune route par défaut n’est créée.

Depuis la racine du dépôt, le test du registre seul se lance avec
~~~
node --no-warnings --test labs/quota/family/essais.cjs
~~~

La validation native est réservée à une machine Linux jetable comme le runner Ubuntu 24.04 de cette branche. Elle utilise Node 24, Python 3.12, iproute2, util-linux, wireguard-tools, nftables et sudo sans interaction. Le gestionnaire Node s’exécute sans privilèges. Seul le processus Python qui crée les réseaux temporaires utilise sudo.

~~~
node --no-warnings labs/quota/family/native.cjs
~~~

Le test complet de la branche inclut cette étape dans la commande existante
~~~
bash labs/quota/check.sh --native
~~~

## Six parcours obligatoires

La commande native exécute d’abord la 10.16 sur des liens directs. La 10.17 refait le parcours avec de nouvelles clés et un registre neuf. Quatre espaces réseau isolent les deux clients, la passerelle du foyer et un routeur sans clé WireGuard. Le routeur relie trois sous-réseaux de documentation distincts. Seul son espace réseau active le transfert IPv4 pendant l’essai. Chaque client dispose uniquement d’une route explicite vers le point de terminaison du foyer en plus de ses routes locales et du tunnel. Aucun lien ne mène au réseau de la machine hôte.

Après 100 000 octets reçus par A et 50 000 par B, le routeur élimine temporairement les paquets vers le foyer. Les compteurs d’entrée des deux liens doivent augmenter et les trois demandes de chaque client doivent rester sans réponse. Les deux réservations restent intactes, sans débit confirmé et avec refus d’une réservation supplémentaire. Le banc rétablit ensuite le trajet et envoie les blocs restants dans les mêmes sessions. Il vérifie les points de terminaison appris par WireGuard et les compteurs de transit du routeur, puis poursuit tous les contrôles de révocation.

### 10.18 — Traduction d’adresses sur la box du foyer

Le troisième parcours place la passerelle sur un réseau privé derrière le routeur. Les clients disposent uniquement du point de terminaison externe simulé. Le banc vérifie l’absence de route vers l’adresse privée de la passerelle. Il impose un filtrage par défaut dans le seul espace réseau de la box avant d’y activer le routage.

1. Sans redirection, deux tentatives WireGuard sont observées sur la box. Il ne doit y avoir ni négociation réussie, ni transfert vers le foyer, ni débit. Le test retire puis recrée les pairs côté client pour écarter les datagrammes en attente.
2. Une règle de traduction de destination (DNAT) redirige un seul port UDP externe vers WireGuard dans le foyer. Une sonde par client sur le port voisin doit rester bloquée. Le test vérifie les compteurs de traduction, les deux sens du transit et les adresses observées aux extrémités.
3. Après les premiers blocs, le filtrage interrompt aussi les flux établis. Au moins six paquets doivent être bloqués. Les transferts reprennent après la levée du blocage. Le banc rejoue ensuite le contrôle des soldes et du retrait.
4. Le banc désactive le routage avant de supprimer la table nftables temporaire et vérifie son absence. Les espaces réseau jetables sont libérés.

Le banc pilote la pause et la reprise. La redirection est explicite et propre à cette simulation. Il reste à tester la récupération automatique de blocs perdus, une box réelle, le NAT opérateur et un relais.

### 10.19 — Relais sans redirection entrante

Le quatrième parcours crée un cinquième espace réseau pour le relais. La box bloque les deux tentatives directes. Elle conserve ce blocage et traduit uniquement les adresses sources des flux ouverts par le foyer vers le relais. Les réponses ne sont acceptées vers le foyer que pour ces flux établis. Aucune redirection entrante n’est ajoutée.

Le relais est un processus temporaire sans privilèges, sans interface WireGuard et sans clé de tunnel. Il transfère les datagrammes inchangés entre deux paires de points de terminaison fixées à l’avance. Un paquet ne peut ni choisir une destination, ni changer l’adresse enregistrée. Chaque canal attend un premier datagramme du foyer. Le banc vérifie le rejet de deux sondes croisées, les échanges dans les deux sens et les adresses apprises par les clients et la passerelle.

Après 100 000 octets utiles pour A et 50 000 pour B, le banc suspend le transfert de datagrammes dans le relais. Il exige au moins trois paquets bloqués par canal et des compteurs de transmission inchangés. Il reprend ensuite les transferts et rejoue la révocation. Le processus doit sortir proprement avant le nettoyage de la box.

Ce test utilise des adresses et des ports fixes dans des réseaux jetables. Le banc commande le passage au relais. Les clients sont joignables dans la simulation. Le relais ne gère ni authentification des utilisateurs, ni découverte de points de terminaison, ni changement d’adresse, ni limitation de débit. Il ne doit pas être exposé sur Internet. La traduction d’adresses côté opérateur, la sélection automatique du chemin et les réseaux mobiles réels restent à vérifier.

### 10.20 — Sélection automatique par réservation

Le routeur laisse A joindre le foyer directement. B ne dispose d’aucune redirection. Le banc prépare les deux trajets possibles. Le composant de sélection ignore les règles du routeur. Il vérifie la réservation en cours et demande des sondes aller-retour à travers le tunnel sur des sockets distincts du transfert utile. Seules trois expirations consécutives déclenchent une bascule. Une réponse de contrôle inattendue, un droit perdu ou un changement de trajet non confirmé interrompent le transfert. Après une bascule, une nouvelle sonde doit réussir.

Le test exige une première sélection directe pour A et une sélection du relais pour B. Après 100 000 octets utiles reçus par A et 50 000 par B, le routeur coupe uniquement le trajet direct de A. Le banc rappelle le même sélecteur pour chaque appareil. Il vérifie le changement des points de terminaison de A, la conservation de sa dernière négociation WireGuard, les compteurs du relais et les deux réservations d’origine. Les transferts se terminent avec les mêmes sessions et les confirmations en double doivent échouer.

Les vérifications ont lieu à des points définis du transfert. Le test ne simule pas une perte au milieu d’un bloc de données. Les adresses des trajets sont connues à l’avance et le relais reste sélectionné après la bascule. La détection en continu, la découverte des adresses, le retour au direct et la traversée d’un réseau mobile réel restent hors du parcours 10.20.

### 10.21 — Continuité pendant le transfert

Le sixième parcours utilise un transfert numéroté de 600 blocs de 1 000 octets pour A. Un identifiant aléatoire distingue le transfert, chaque bloc possède un numéro et chaque accusé doit correspondre. Le client vérifie le contenu et ignore un doublon identique. B échange un bloc tous les six blocs confirmés de A sur un canal indépendant. Le banc coupe le trajet direct pendant la réponse au bloc 101. Il perd aussi l’accusé du bloc 180 sur le relais. Ces pertes sont injectées dans le routeur virtuel et vérifiées par des compteurs. Le sélecteur ne reçoit pas le calendrier des pannes.

Une expiration déclenche des sondes avant de réessayer le même bloc. Trois tentatives maximum par bloc. Le retour au direct est testé tous les 100 blocs après la bascule. La première tentative échoue, la suivante doit réussir après la remise en service du trajet. Le banc vérifie les points de terminaison, les 600 blocs reçus dans l’ordre, les deux répétitions, le doublon ignoré, les réservations et le refus des doubles débits. Le contrôle de retrait et d’épuisement suit le transfert.

Les volumes portent sur le contenu unique du protocole de test. Une retransmission consomme des octets réseau. Le registre confirme chaque réservation en une fois. Une panne du système pendant le transfert, les pertes arbitraires sur un flux Internet, la facturation du trafic IP et le fonctionnement Android sur données mobiles ne sont pas couverts par cette preuve.

## Résultats exigés pour les six parcours

1. Les deux appareils envoient des demandes simultanées. La passerelle vérifie les deux négociations et les octets transportés. Les clients vérifient chaque réponse avant la confirmation du débit.
2. A reçoit 600 000 octets sur 1 200 000. B reçoit 100 000 octets et réserve 200 000 de plus. À mi-parcours de cette réservation, la passerelle retire les adresses autorisées de A et vérifie le blocage. SQLite invalide son accès et inscrit le retrait à terminer dans une même transaction.
3. Le superviseur interrompt trois processus successifs avec SIGKILL. Le premier s’arrête après cette transaction, le deuxième après le retrait du pair avant transmission de la réponse, le troisième après la dernière lecture réseau avant transmission de la preuve. Un quatrième processus termine le retrait. Chaque reprise garde le même identifiant et incrémente le numéro de tentative. Une tentative ancienne ne peut pas valider le retrait.
4. Après chacun des quatre passages, trois demandes de A doivent rester sans réponse et le compteur d’envoi du client doit augmenter. B reçoit chaque fois 25 000 octets sur la même session. Sa réservation doit être confirmée une seule fois et il lui reste 500 000 octets.
5. Le registre est fermé puis rouvert. Les interfaces de la passerelle et de B sont arrêtées puis remontées. A reste exclu. B utilise exactement son solde, puis perd l’accès. Un octet de plus est refusé.
6. Le test exige la disparition des interfaces et du registre temporaire. Seuls des bilans agrégés sont imprimés.

## Portée

La base temporaire est créée au format 2, sans migration depuis la 10.15b. Le registre conserve des empreintes. Le superviseur fournit la clé publique cible et vérifie l’identité de la passerelle. Le scénario traite un seul retrait en attente. Le superviseur et la passerelle restent actifs pendant les pannes des processus de retrait.

Les quotas portent sur les octets utiles du protocole d’essai. Seul le processus de test dirige les transferts. Une réservation sans confirmation reste bloquée. L’approbation et les confirmations sont internes au laboratoire. L’essai ne couvre pas une interruption avant la première transaction de retrait, un redémarrage du système, une panne du superviseur, les téléphones physiques ou la traversée d’Internet.
