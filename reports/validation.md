# Vérification de la livraison

Exécutions réalisées le **9 novembre 2026**, sous Windows avec **Python 3.11.15**. Les commandes ci-dessous ont réellement été exécutées ; les résultats ne sont pas des exemples.

| Vérification | Résultat observé |
|---|---|
| `python -m scripts.bootstrap` | Génération, entraînement de 200 arbres et évaluation terminés, artefacts présents |
| `python -m pytest -q --junitxml=reports/pytest-results.xml` | **95 passed in 87.13s**, zéro échec, erreur ou test ignoré |
| `python -m pytest tests/test_app.py -q --junitxml=reports/pytest-app-results.xml` | **7 passed in 36.56s**, après la dernière correction d'affichage de la source active |
| `python -m scripts.evaluate` | Métriques réelles et synthèse Markdown recalculées |
| `python -m pip check` | `No broken requirements found.` |
| `python -m compileall -q src scripts app.py` | Code compilé sans erreur |
| Analyse syntaxique PowerShell de `Installer.ps1` | Valide ; réinstallation complète sur une autre machine non exécutée |
| Serveur Streamlit local | Démarré sur `http://127.0.0.1:8501` |
| Parcours navigateur Edge / Playwright | Dashboard, démoA, investigation et évaluation consultés, **aucune erreur JavaScript** |
| Rapport PDF | **10 pages**, comptées avec pypdf ; rendues avec Poppler et inspectées visuellement |

Les XML pytest détaillent les cas exécutés. Les sept tests d'interface sont inclus dans les 95 tests de la suite complète ; leur relance n'ajoute pas sept nouveaux cas au total.

## Périmètre des tests

- Formats JSON, champs requis, dates avec fuseau, identité non ambiguë et doublons.
- Fichier vide, tableau vide, données invalides et absence d'événements IAM.
- Fenêtres semi-ouvertes, caractéristiques exactes, absence de labels et d'identifiants dans le modèle.
- Déterminisme du générateur, partitions chronologiques et événements/scénarios disjoints.
- Seuils des quatre règles, preuves réelles, causalité temporelle de R02 et limites de R04.
- Vrai entraînement et calibration, sauvegarde/chargement identiques, inférence sur données nouvelles.
- Configurations de prétraitement incompatibles et valeurs numériques invalides refusées.
- Métriques connues, scénarios manqués, délais à fermeture des fenêtres et FPR non définie sans normaux.
- Contrôles communs d'indépendance du test dans le CLI et l'interface.
- Quatre démonstrations exécutant réellement les moteurs, exports CSV et parcours des cinq pages Streamlit.
- Réanalyse après changement de règle ou remplacement du modèle et actualisation de la source affichée.

## Résultats de référence

Test synthétique de 2 484 événements et 211 fenêtres, dont 30 suspectes :

| Méthode | TP | FP | TN | FN | Précision | Rappel | F1 | FPR |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Règles | 24 | 4 | 177 | 6 | 85,71% | 80,00% | 0,8276 | 2,21% |
| Isolation Forest | 24 | 1 | 180 | 6 | 96,00% | 80,00% | 0,8727 | 0,55% |

Les valeurs exactes et les empreintes des entrées sont dans `evaluation.json`. Aucune modification des seuils n'a été effectuée à partir de ces résultats de test. Les six séquences subtiles manquées restent présentes dans les exports et le rapport.

## Captures et contrôle visuel

Les captures de la version finale sont conservées dans `reports/screenshots/` : dashboard, démonstrations, investigation et évaluation. Les pages PDF ont été inspectées pour contrôler la lisibilité, les marges, la pagination, les tableaux et les figures. Aucun défaut bloquant constaté.

Le sandbox Windows imposait des restrictions sur son dossier Temp et les sockets locaux. Les tests redirigent leurs fichiers temporaires vers `tmp/` ; le serveur et le navigateur ont été vérifiés avec les permissions locales nécessaires. Ces adaptations ne changent pas les prédictions.

Ces vérifications portent sur l'application locale et les données synthétiques fournies, pas sur une infrastructure AWS réelle.
