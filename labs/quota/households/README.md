# Phase 10.3 • Isolation entre foyers

Le laboratoire utilise uniquement des comptes fictifs et une base PostgreSQL temporaire sur socket Unix. Les scripts ne lisent aucune configuration Supabase. Ne pas utiliser ces fichiers en production ou comme migrations de l’application.

## Rejouer les essais

Dans une VM Linux jetable avec Node 24, npm, PostgreSQL 16 ou 17, pg_config et les outils clients, installer les dépendances du dépôt avec `npm ci`. Avec un compte non privilégié, lancer `bash labs/quota/check.sh` depuis la racine. Les tests contrôlent le registre des quotas avant de créer le schéma des foyers.

La commande `bash labs/quota/check.sh --native` ajoute les essais du noyau Linux dans des espaces réseau temporaires. Ce mode nécessite sudo sans interaction, WireGuard, nftables, iproute2 et ping. Il est destiné à la VM de test. Toutes les clés sont temporaires. Les tests n’installent aucune route Internet.

## Ce que mesure chaque scénario

* Les agents simulés vérifient les droits, la perte de contact et la reprise d’un relevé. Le code temporaire à huit chiffres expire en deux minutes avec cinq essais. Les membres sont préinscrits. Le propriétaire approuve l’appareil avant toute session.
* Un même appareil peut appartenir à deux foyers. Le registre distingue la combinaison du foyer et de l’empreinte de la clé publique. Les ressources et les sessions dépendent de l’identité de l’appelant côté serveur.
* Les essais simultanés attendent deux connexions PostgreSQL bloquées sur une même ligne, directement ou en chaîne. Ils couvrent l’invitation, la réservation, la prise en charge par un agent, le relevé, la clôture et la révocation pendant l’ouverture.
* Si la révocation intervient avant la prise en charge, le quota reste réservé jusqu’au constat d’absence transmis par l’agent du foyer. Une session déjà prise en charge exige la procédure normale de retrait.
* L’essai natif crée deux réseaux indépendants, chacun avec une passerelle et un client. Les clients ont la même clé de test et la même adresse dans les deux réseaux. Deux adresses privées de la passerelle représentent une ressource autorisée et une ressource interdite. Seuls les échos ICMP vers la première sont admis. Les paquets refusés par la règle de quota sont comptés séparément.
* Le scénario exige que le retrait du client du foyer A laisse B utilisable. Il relance les deux interfaces de B en gardant les règles en mémoire. Il confirme que le quota bloque le paquet suivant, puis vérifie les compteurs et la restitution du reliquat après disparition du pair.

## Limites

Les identités SQL et le contrôleur sont des outils de laboratoire. Le rôle de service, le paramètre de session et les attestations supposent un serveur et un agent de confiance. Les démonstrations ne couvrent ni un agent malveillant ni une authentification de production. Le programme de test pilote les passerelles dans une VM. Les cibles ICMP ne sont ni des caméras ni des services de fichiers. Le délai de 60 secondes en cas de perte du contrôle est simulé. Le redémarrage complet de la machine avec perte des compteurs, le relais, la sortie Internet et l’installation sur Windows restent à valider séparément.
