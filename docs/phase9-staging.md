# DataPlus · Procédure future pour Supabase Staging

**État initial — aucune exécution autorisée.** Cette procédure décrit une validation ultérieure avec des données synthétiques. Le workflow GitHub de phase 9 reste entièrement local. Aucun secret Staging ne doit lui être fourni.

## 1. Décider si la validation peut commencer

- Obtenir une autorisation écrite indiquant la référence exacte du projet Staging, la révision testée, la fenêtre de test, les écritures prévues, la conservation des données et le responsable de l’arrêt. Une autorisation de test ne vaut pas autorisation de migration, de déploiement ou de suppression.
- Vérifier les résultats SQL, backend, Flutter, trafic natif Linux et les essais propres à Windows pour tout parcours qui utilise WSL. Reporter la séance si une preuve requise manque.
- Utiliser un Staging dédié, sans client réel, compte réel, facturation, trafic Internet de clients ou intégration de paiement. Vérifier qu’aucun coût supplémentaire n’est requis. Disposer d’une sauvegarde vérifiée et d’un plan de reprise approuvé. Sans ces conditions, arrêter.
- Comparer la référence du projet dans le tableau de bord avec celle approuvée, l’hôte HTTPS de l’API et la configuration du backend. Exclure explicitement la production. Refuser toute redirection, ambiguïté ou adresse inattendue. Ne jamais se fier au seul nom affiché « Staging ».

## 2. Précontrôles en lecture seule après autorisation

Si le registre est absent et le schéma correspond à M6, suivre d’abord le [plan de migration M6 vers M9 avec durcissement des profils](phase9-profiles.md). Cette situation exige une autorisation de migration distincte avant les essais fonctionnels. Le projet contient désormais dix fichiers de migration pour la phase 9.

1. Relever les versions dans l’historique des migrations. Comparer les définitions SQL, signatures, droits, déclencheurs et politiques RLS au correctif approuvé. Vérifier en particulier les cibles V2, les attestations, la finalisation, la réservation IP, la création de session et l’inventaire de la passerelle. Si une migration est absente, suspendre la procédure et préparer une demande distincte.
2. Les fonctions de traitement et l’inventaire sont réservés au backend. Vérifier les droits sans appeler de RPC de mutation. Ne pas exécuter de réinitialisation, de commande de publication de schéma, d’assertions locales avec `dblink`, de script `scripts/phase9/` ou de test local d’intégration contre Staging.
3. Vérifier l’absence de sessions ouvertes, d’opérations inachevées ou en examen manuel, d’appareils réels et de workers concurrents. **La prise de bail est globale.** Le démarrage du backend peut traiter des opérations déjà présentes. En cas de doute, ne pas démarrer.
4. Réserver une passerelle de test isolée. Confirmer son empreinte, la persistance de sa clé serveur, son inventaire initial et la séparation du réseau de production. Ne jamais copier une clé de production. Ne pas désactiver les protections de configuration du backend.
5. Préparer deux comptes de test distincts, deux appareils virtuels ou physiques de test et leurs clés neuves. Utiliser un gestionnaire de secrets et un processus isolé. La clé de service reste exclusivement côté serveur. Aucun jeton, mot de passe, clé privée, fichier de configuration ou contenu de `wg show … dump` dans les traces.

## 3. Parcours autorisé avec écritures minimales

L’opérateur confirme une dernière fois la cible et la fenêtre approuvées. Employer le backend de test approuvé et les routes authentifiées. Le script historique `test:phase9:device-peer-staging` comporte des écritures et un nettoyage. Il ne fait pas partie de ce parcours et ne constitue pas une preuve du scénario complet.

| Étape | Résultat obligatoire |
| --- | --- |
| Enregistrer A et B avec le premier compte | Clés publiques et IP distinctes. Une nouvelle demande identique conserve l’identité et l’IP. |
| Contrôler l’isolation avec le second compte | Les identités et sessions du premier compte ne sont ni lisibles ni modifiables depuis ce compte. |
| Ouvrir les deux tunnels | Échange récent, compteurs bidirectionnels et réponses réelles des deux appareils vers la passerelle isolée. |
| Demander la révocation de A par `POST /api/v1/devices/{id}/revoke` | L’intention SQL précède le retrait. Vérifier le refus d’une nouvelle session et du provisionnement pendant le traitement. |
| Interrompre uniquement le worker de test si cette panne est autorisée | Aucune fausse finalisation. Reprendre avec le même serveur et laisser expirer le bail normalement. Ne jamais éditer un statut, un bail ou une attestation. |
| Observer la finalisation et répéter la demande | Chaque clé ciblée est absente de l’interface et couverte par les attestations attendues. La session de A est arrêtée et la répétition reste sûre. B communique toujours. |
| Redémarrer uniquement la passerelle de test si autorisé | Même empreinte serveur. A reste absent et sans réponse avec sa clé originale. B obtient un nouvel échange et des réponses. |

Si le scénario de panne n’est pas autorisé, le consigner comme non exécuté sur Staging. Ne jamais jouer une panne sur un service partagé.

## 4. Arrêt, conservation et compte rendu

Dès qu’une cible est inconnue, que la passerelle change, qu’un tiers apparaît ou qu’une vérification échoue, suspendre les essais et isoler le trafic du laboratoire. Ne pas forcer la finalisation ni restaurer une ancienne configuration WireGuard. Confier toute opération en examen manuel à l’opérateur habilité. Une reprise doit rétablir l’identité de la passerelle et contrôler les pairs avant de reprendre le trafic.

Terminer via les routes normales les seules sessions de test autorisées, révoquer B si prévu, vérifier l’absence de trafic résiduel et arrêter le worker dédié. Conserver l’historique et les réservations. Toute suppression ou restauration nécessite une autorisation distincte. Révoquer les accès temporaires selon le plan approuvé.

Le compte rendu mentionne le SHA, la cible masquée, les heures UTC, les observations de trafic et de sessions par appareil, le résultat des reprises, les cas non exécutés et la décision du responsable. Un résultat incomplet maintient la phase ouverte.
