# DataPlus 10.15b — Deux appareils du même foyer

Ce laboratoire associe un registre SQLite temporaire aux mesures de deux clients WireGuard dans trois espaces réseau anonymes. Il ne modifie ni les interfaces du foyer ni une base distante. Les adresses et les identités sont fictives. Aucune route par défaut n’est créée.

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

## Résultats exigés

1. Les deux appareils envoient des demandes simultanées. La passerelle vérifie les deux négociations et les octets transportés. Les clients vérifient chaque réponse avant la confirmation du débit.
2. A reçoit 600 000 octets sur 1 200 000. B reçoit 100 000 octets et réserve 200 000 de plus. À mi-parcours de cette réservation, le gestionnaire révoque A. La passerelle vérifie son retrait. Trois tentatives chiffrées de A doivent rester sans réponse. B termine sa réservation sur la même session et conserve 500 000 octets.
3. Le registre est fermé puis rouvert. Les interfaces de la passerelle et de B sont arrêtées puis remontées. A reste exclu. B utilise exactement son solde, puis perd l’accès. Un octet de plus est refusé.
4. Le test exige la disparition des interfaces et du registre temporaire. Seuls des bilans agrégés sont imprimés.

Les quotas portent sur les octets utiles de ce protocole d’essai. Seul le processus de test dirige les transferts. Une réservation sans confirmation reste bloquée. L’autorisation de l’administrateur et les confirmations des clients sont internes au laboratoire. Ce scénario ne couvre pas le redémarrage du système, les téléphones physiques, la traversée d’Internet ni la restauration après une panne entre la décision de révocation et le retrait du pair.
