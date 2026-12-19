# Plan de reconstruction académique

État : **phases 1 à 4 terminées**. Vérification globale et lancement des deux
interfaces réalisés à la demande de l'utilisateur. Phase 5 réorientée à la demande de l’utilisateur : HTML simple comme interface
principale, Streamlit conservé en option. L’harmonisation finale reste en phase 6.

## Objectifs et architecture cible

Python reste central. Le choix utilisateur du 16 novembre remplace la cible Streamlit :
HTML/CSS/JavaScript simples comme frontend principal, Streamlit disponible en option. Réutiliser les fonctions simples déjà
opérationnelles ; aucune nouvelle dépendance ni couche de framework nécessaire.

Flux : JSON → `load_events` → `prepare_events` → `build_windows` → règles et
Isolation Forest → évaluation / Streamlit. `pipeline.analyze` orchestre les
appels communs. Les labels contrôlent la normalité de train/validation et servent
à l'évaluation ; ils n'entrent jamais dans les features ou les prédictions.
Train, validation et test restent distincts ; aucun seuil, résultat expérimental,
fichier de données ou modèle sauvegardé n'est modifié par cette phase.

## Phases et critères de validation

| Phase | Périmètre | Critère de sortie |
|---|---|---|
| 1 — Données | Chargeur, prétraitement, features, intégration pipeline | JSON invalide rejeté, IAM/UTC/identité vérifiés, fenêtres 15 min et sept features exactes, tests et exemple documentés |
| 2 — Règles (terminée) | Moteur conservé, R02 simplifiée, tests renforcés | Seuils inclusifs, chronologie, séparation identité/fenêtre et preuves vérifiés ; résultats identiques sur les sept jeux existants |
| 3 — ML (terminée) | Isolation Forest conservé, contrôles d'entrée/chargement renforcés, tests du script d'entraînement | Train/validation distincts, seuil et prédictions préservés, sauvegarde/chargement vérifiés ; 147 tests des phases 1 à 3 réussis |
| 4 — Évaluation (terminée) | Contrôle des annotations, métriques, délais et exports | Résultats et sept rapports identiques ; 225 tests validés après relance des 15 tests HTTP hors restriction réseau |
| 5 — HTML simple | Interface existante allégée selon la nouvelle préférence utilisateur | Fonctions conservées, 28 tests HTML réussis et vérification visuelle |
| 6 — Vérification finale | Tests globaux et documentation | Parcours professeur reproductible, documentation cohérente, limites explicites |

Chaque phase commence par une inspection et une référence de tests, puis des
changements ciblés, des vérifications et une mise à jour de PROGRESS/CODE_GUIDE.
Les documents historiques décrivent encore HTML comme interface principale :
ce plan définit la cible, sans prétendre que la migration est déjà réalisée.
Les exigences connues proviennent de la demande et du dépôt ; un cahier des
charges externe non présent devra être confronté au résultat en phase 6.
