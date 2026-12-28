# DataPlus 10.17 — Accès au foyer depuis deux réseaux simulés

Ce laboratoire associe un registre SQLite temporaire aux mesures de deux clients WireGuard dans des espaces réseau anonymes. Il ne modifie ni les interfaces du foyer ni une base distante. Les adresses et les identités sont fictives. Aucune route par défaut n’est créée.

Depuis la racine du dépôt, le test du registre seul se lance avec
~~~
node --no-warnings --test labs/quota/family/essais.cjs
~~~

La validation native est réservée à une machine Linux jetable comme le runner Ubuntu 24.04 de cette branche. Elle utilise Node 24, Python 3.12, iproute2, util-linux, wireguard-tools et sudo sans interaction. Le gestionnaire Node s’exécute sans privilèges. Seul le processus Python qui crée les réseaux temporaires utilise sudo.

~~~
node --no-warnings labs/quota/family/native.cjs
~~~

Le test complet de la branche inclut cette étape dans la commande existante
~~~
bash labs/quota/check.sh --native
~~~

## Deux parcours obligatoires

La commande native exécute d’abord la 10.16 sur des liens directs. La 10.17 refait le parcours avec de nouvelles clés et un registre neuf. Quatre espaces réseau isolent les deux clients, la passerelle du foyer et un routeur sans clé WireGuard. Le routeur relie trois sous-réseaux de documentation distincts. Seul son espace réseau active le transfert IPv4 pendant l’essai. Chaque client dispose uniquement d’une route explicite vers le point de terminaison du foyer en plus de ses routes locales et du tunnel. Aucun lien ne mène au réseau de la machine hôte.

Après 100 000 octets reçus par A et 50 000 par B, le routeur élimine temporairement les paquets vers le foyer. Les compteurs d’entrée des deux liens doivent augmenter et les trois demandes de chaque client doivent rester sans réponse. Les deux réservations restent intactes, sans débit confirmé et avec refus d’une réservation supplémentaire. Le banc rétablit ensuite le trajet et envoie les blocs restants dans les mêmes sessions. Il vérifie les points de terminaison appris par WireGuard et les compteurs de transit du routeur, puis poursuit tous les contrôles de révocation.

Le banc pilote la pause et la reprise. Il ne teste ni la retransmission automatique de blocs perdus, ni la découverte d’une box, ni la traduction d’adresses (NAT), ni un relais Internet.

## Résultats exigés pour les deux parcours

1. Les deux appareils envoient des demandes simultanées. La passerelle vérifie les deux négociations et les octets transportés. Les clients vérifient chaque réponse avant la confirmation du débit.
2. A reçoit 600 000 octets sur 1 200 000. B reçoit 100 000 octets et réserve 200 000 de plus. À mi-parcours de cette réservation, la passerelle retire les adresses autorisées de A et vérifie le blocage. SQLite invalide son accès et inscrit le retrait à terminer dans une même transaction.
3. Le superviseur interrompt trois processus successifs avec SIGKILL. Le premier s’arrête après cette transaction, le deuxième après le retrait du pair avant transmission de la réponse, le troisième après la dernière lecture réseau avant transmission de la preuve. Un quatrième processus termine le retrait. Chaque reprise garde le même identifiant et incrémente le numéro de tentative. Une tentative ancienne ne peut pas valider le retrait.
4. Après chacun des quatre passages, trois demandes de A doivent rester sans réponse et le compteur d’envoi du client doit augmenter. B reçoit chaque fois 25 000 octets sur la même session. Sa réservation doit être confirmée une seule fois et il lui reste 500 000 octets.
5. Le registre est fermé puis rouvert. Les interfaces de la passerelle et de B sont arrêtées puis remontées. A reste exclu. B utilise exactement son solde, puis perd l’accès. Un octet de plus est refusé.
6. Le test exige la disparition des interfaces et du registre temporaire. Seuls des bilans agrégés sont imprimés.

## Portée

La base temporaire est créée au format 2, sans migration depuis la 10.15b. Le registre conserve des empreintes. Le superviseur fournit la clé publique cible et vérifie l’identité de la passerelle. Le scénario traite un seul retrait en attente. Le superviseur et la passerelle restent actifs pendant les pannes des processus de retrait.

Les quotas portent sur les octets utiles du protocole d’essai. Seul le processus de test dirige les transferts. Une réservation sans confirmation reste bloquée. L’approbation et les confirmations sont internes au laboratoire. L’essai ne couvre pas une interruption avant la première transaction de retrait, un redémarrage du système, une panne du superviseur, les téléphones physiques ou la traversée d’Internet.
