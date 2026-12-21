# Phase 9 · Préparation de la migration des profils sur Staging

## Décision de sécurité

Le diagnostic communiqué pour DataPlus-Staging correspond à M6 sur PostgreSQL 17.12, après normalisation CRLF/LF. La table `supabase_migrations.schema_migrations` est absente. La concordance du schéma ne prouve pas l’historique des fichiers. Conserver les neuf migrations d’origine sans les modifier. Pour ce projet seulement, prévoir le passage de M6 à M7, M8 et M9, puis `20261220223650_harden_profiles_permissions.sql`. Une base neuve doit recevoir les dix fichiers dans l’ordre.

Les trois politiques RLS de `public.profiles` conservent leurs conditions de propriété. Elles utilisent `auth.uid() = id` et contrôlent l’ancienne et la nouvelle ligne lors d’une mise à jour. Le fait qu’une politique s’applique à PUBLIC ne confère aucun droit de table. RLS ne protège pas TRUNCATE.

| Rôle | Accès direct final à profiles |
| --- | --- |
| PUBLIC, anon | Aucun |
| authenticated | SELECT sur les cinq colonnes actuelles. INSERT sur id, full_name et avatar_url. UPDATE sur ces trois colonnes et last_sign_in_at. Aucun droit sur une future colonne par défaut. |
| service_role | Aucun. BYPASSRLS reste inchangé, et exige toujours les privilèges SQL nécessaires. |

Le navigateur lit les cinq colonnes explicitement, actualise `last_sign_in_at` et envoie seulement `id`, `full_name` et `avatar_url` dans son upsert. PostgREST inclut `id` dans la mise à jour sur conflit. La politique RLS empêche un transfert de propriété. Le rôle `authenticated` peut lire `created_at` sans pouvoir le fournir ou le modifier. À l’inscription, le trigger reprend la date d’Auth. Si le profil manque, le nouvel upsert laisse PostgreSQL fournir la date de création de la ligne.

**Compatibilité à vérifier avant la maintenance** — Les anciennes versions du client qui envoient encore `created_at` recevront une erreur de permission (42501), même pour une date inchangée. La version corrigée du client est compatible avec le schéma M6. Prévoir son adoption et la vérification des clients en cache avant la restriction SQL. Toute mise en service requiert un accord séparé.

Le backend `server/src/supabase-data.ts` consulte le profil avec le jeton utilisateur. Aucune lecture directe des profils par la clé serveur n’a été trouvée dans le dépôt. Vérifier les intégrations et outils d’administration externes avant d’autoriser ce retrait. La création du profil passe toujours par le trigger sur `auth.users`. Sa fonction `public.handle_new_user()` conserve son propriétaire et son mode SECURITY DEFINER. Son chemin de recherche exclut les schémas applicatifs et l’exécution directe est retirée aux rôles de l’API. La table cible est qualifiée dans le corps de la fonction.

## Ce qui doit arrêter l’intervention

- Identité du projet non confirmée dans le tableau de bord, l’URL de l’API et la configuration du backend. Un nom de base ou une constante SQL ne prouve jamais la cible.
- Écart de schéma hors M6, registre apparu entre-temps, intégration dépendant de l’ancien accès, ancien client non vérifié ou privilège inattendu hérité.
- Copie chiffrée, restauration isolée ou date de sauvegarde non vérifiables. Aucun achat ni activation d’option payante.
- Écritures concurrentes, session ouverte, appareil réel, demande de révocation non traitée, inventaire WireGuard inconnu, IP ou clé suspecte. Les anciens pairs sans identité de passerelle ne sont pas réinstallés automatiquement depuis le disque.
- Autorisation ou preuve d’essai requise manquante, notamment pour tout parcours Windows/WSL2 concerné.

## Préparation et exécution future

1. Obtenir un accord écrit pour le périmètre exact et une fenêtre de maintenance. Arrêter les nouvelles inscriptions et connexions, laisser terminer les sessions, puis suspendre les écritures et workers. Isoler le trafic et conserver les demandes de révocation. Contrôler le serveur, son identité et les clés réellement présentes. Ne jamais réactiver de clé pour simplifier le test.
2. Relever les effectifs et l’empreinte des neuf tables. Consigner les empreintes des sources, les décisions, les heures UTC et les résultats hors base. Confirmer les 276 contrôles M6 et l’absence de registre. Éviter toute reconstruction de l’historique, publication automatique, réinitialisation ou réparation du registre.
3. Effectuer une sauvegarde cohérente protégée pendant le gel. Couvrir données, schéma, séquences, propriétaires, privilèges, triggers, fonctions, RLS, dépendances Auth, extensions et rôles. Conserver séparément les fichiers Storage et l’état sécurisé du laboratoire. Tester la restauration sur un environnement isolé vide et compatible, sans worker ni sortie réseau. Comparer l’empreinte, les effectifs, les interdictions et les autorisations. Si les objets gérés empêchent une restauration fidèle, suspendre la migration.
4. Seulement après accord, exécuter l’ensemble M7 → M8 → M9 → sécurité dans une transaction unique avec verrou immédiat sur les neuf tables, contrôle M6 et comparaison de l’empreinte avant et après. Refuser une exécution partielle dans l’éditeur. Vérifier les contrôles finaux avant validation. Le paquet de maintenance contient les fichiers 01, 02 et 03 pour cette exécution manuelle.
5. Vérifier immédiatement les 528 contrôles normalisés, les permissions effectives et la conservation des données pendant le gel. L’empreinte attendue des métadonnées est `05fe2ade26df89bcfe37c0a0de27ab3c2897a52857742cddd39140215bf40561` pour la référence PostgreSQL 17.12. Les dix contrôles modifiés par rapport à M9 concernent les ACL, les cinq colonnes de profiles et sa fonction de création. Aucune politique RLS ne doit changer.
6. Si le résultat d’une transaction est inconnu, rester en maintenance et identifier le palier depuis une nouvelle connexion. Ne pas rejouer sans vérification. Avant validation, une exception annule la transaction. Après validation, obtenir une décision distincte pour la restauration ou la correction. Conserver les modifications récentes et rapprocher toutes les révocations du dernier inventaire fiable. Ne jamais remettre en ligne une sauvegarde qui réautorise une clé interdite.
7. Après autorisation distincte des tests fonctionnels, contrôler avec deux utilisateurs synthétiques la création du profil, la mise à jour du nom et de l’avatar, la dernière connexion, la date de création inchangée, le refus d’accès croisé et le refus du rôle anonyme. Puis suivre [les essais spécifiques au VPN](phase9-staging.md). Aucun démarrage automatique du worker.

## Régression locale uniquement

Utiliser le laboratoire temporaire du workflow `phase9-validation.yml`. Le vérificateur `scripts/phase9/verify-sql.py` contrôle les dix versions en installation neuve, l’isolation des profils et les assertions de révocation. Il exige le retour arrière des deux suites. Le test d’intégration local utilise les véritables API Auth et PostgREST. Ne jamais exécuter ces tests sur Staging. L’installation manuelle sans historique est contrôlée par le comparateur du schéma, indépendamment du vérificateur CLI.
