# Architecture définitive

Application Python 3.11 locale, sans service AWS, base de données ou connexion Internet à l'exécution. L'interface HTML communique avec Python par HTTP sur la boucle locale `127.0.0.1:8000` uniquement.

```text
scripts/generate_data.py -> data/{train,validation,test}.json + *.labels.json
                                     |
                         src/data_loader.py (Pydantic)
                                     |
                         src/preprocessing.py (UTC, IAM, tri)
                                     |
                  src/feature_engineering.py (identité x fenêtre)
                                     |
                +--------------------+--------------------+
                |                                         |
        src/rule_engine.py                      src/anomaly_detector.py
                |                                  modèle joblib
                +--------------------+--------------------+
                                     |
                            src/pipeline.py
                       /           |                 \
        web_app.py -> web/    app.py Streamlit     src/evaluation.py
                           (interface en option)   + labels séparés
                                                         |
                                                 reports/ (CSV, JSON, rapport)
```

## Modules et contrats

- `data_generator.generate_all(output_dir, seed=42)` : écrit les trois partitions chronologiques, les quatre démonstrations et un manifeste. Les événements ne portent aucun label. Les sidecars `*.labels.json` contiennent `events` (dictionnaire eventID -> `{is_anomaly, scenario_id, scenario_type}`) et `scenarios` (liste de `{scenario_id, scenario_type, identity, start, end, is_anomaly}`).
- `data_loader.load_events(source)` : chemin, octets, texte JSON ou objet déjà décodé ; retourne une liste d'événements validés (dictionnaires, eventTime datetime UTC). Entrées acceptées : enveloppe `Records` ou tableau. Un fichier invalide est rejeté entièrement avec une erreur lisible.
- `preprocessing.prepare_events(events, settings=None)` : DataFrame trié, colonnes `event_id, timestamp, identity, event_name, source_ip, error_code, is_sensitive, is_privilege, is_off_hours`, plus champs utiles à l'investigation. Conserve uniquement `iam.amazonaws.com`. Identité = ARN, ou compte + principalId si ARN absent. Aucune identité anonyme partagée.
- `feature_engineering.build_windows(events_df, settings=None)` : DataFrame avec `window_id, identity, window_start, window_end, event_ids` et les sept colonnes `FEATURE_COLUMNS`. Fenêtres UTC fixes, semi-ouvertes [début, fin[. Aucune ligne pour une fenêtre sans événements.
- `rule_engine.evaluate_rules(windows, events_df, settings=None)` : une ligne par fenêtre, `window_id, rule_anomaly, rule_ids, rule_alerts`. Chaque alerte contient règle, condition, sévérité, description et event_ids justificatifs. R02 exige une chronologie clé puis appels ultérieurs ; R04 mesure plusieurs IP dans la fenêtre, pas une réputation IP.
- `anomaly_detector.AnomalyDetector` : `fit(train_windows, validation_windows, settings)`, `predict(windows)`, `save(path)`, `load(path)`. Les sept features sont une liste blanche. Score = `-score_samples`, croissant avec l'anomalie. Seuil = quantile normal de validation, décision strictement supérieure au seuil. Les horaires et fenêtres font partie du contrat sauvegardé.
- `pipeline.analyze(source, detector, settings=None)` : résultat contenant `events`, `windows`, `results` (fusion scores/règles) et `alerts` (une alerte par méthode et fenêtre). Utilisé sans duplication par les scripts, les cinq onglets HTML et l'interface Streamlit initiale.
- `evaluation.evaluate_results(results, labels)` : même unité identité/fenêtre pour les deux méthodes ; union des labels des événements d'une fenêtre. Délai = fin de première fenêtre en alerte moins début réel du scénario, avec scénarios manqués explicitement signalés. Ce délai hors ligne suppose les fenêtres closes et exclut livraison CloudTrail/calcul.

## Interface HTML locale

- `web_app.py` utilise le serveur HTTP standard de Python, lié à `127.0.0.1:8000`. `web/index.html`, `web/style.css` et `web/app.js` constituent la page et ses cinq onglets, sans framework ou ressource CDN.
- L'import transmet le JSON au serveur ; `SentinelService.analyze_source` appelle le pipeline existant. Les démonstrations chargent les fichiers locaux autorisés, et l'évaluation appelle `evaluate_independent_test` avec les mêmes contrôles de chronologie et de couverture des labels que le CLI.
- Les réponses contiennent les résultats calculés et les événements associés. Aucun modèle de langage ne produit les textes de l'interface ; celle-ci utilise des libellés du cahier des charges et des valeurs des données.
- Les quatre dernières analyses restent en mémoire sous un identifiant propre. Les exports CSV utilisent cet identifiant, afin de rester associés à la bonne analyse même si un autre onglet charge une nouvelle source. Un redémarrage ou la préparation du laboratoire vide cette mémoire.
- `Lancer_CloudTrail_Sentinel.bat` ouvre cette interface. `Lancer_Streamlit.bat` conserve l'accès à l'interface initiale sur le port 8501. Les seuils de l'interface HTML se configurent dans `config/settings.json`.

## Protocole expérimental

1. Train normal uniquement, avec diversité et opérations administratives légitimes.
2. Validation normale à dates distinctes ; seuil choisi pour un budget cible de 2 % de faux positifs, sans utiliser le test.
3. Test ultérieur figé : normaux courants, normaux difficiles et trois familles suspectes avec répétitions et intensités variées. Aucun scénario n'est partagé entre partitions.
4. Labels dans des fichiers séparés ; les identifiants, IP brutes, heures brutes et noms de scénario n'entrent pas dans le modèle.
5. Comparaison au niveau des fenêtres, erreurs et résultats par scénario conservés. Une anomalie ne prouve jamais une compromission.

## Plan de réalisation

1. Architecture et contrats (ce document).
2. Générateur et partitions indépendantes.
3. Validation, normalisation et caractéristiques.
4. Quatre règles traçables.
5. Entraînement, calibration, sauvegarde et inférence.
6. Évaluation réelle, confusion, erreurs, délais.
7. Cinq onglets HTML, investigations, exports et initialisation locale ; interface Streamlit initiale conservée en option.
8. Tests unitaires, intégration et exécution de l'interface.
9. README, guide pédagogique, rapport expérimental de 8 à 12 pages et déroulé de soutenance.
