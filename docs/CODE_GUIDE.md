# Guide du code — phases 1 à 4

## Responsabilités et circulation des données

| Module / fonction | Entrée | Traitement | Sortie |
|---|---|---|---|
| `data_loader.load_events` | Path, chemin texte, JSON texte, bytes UTF-8, dict Records ou liste | Taille, syntaxe, structure, champs Pydantic, unicité eventID, conversion UTC | Liste de dictionnaires validés ; eventTime est un datetime UTC |
| `preprocessing.prepare_events` | Liste validée et Settings facultatif | Filtre IAM exact, identité, indicateurs, tri timestamp puis event_id | DataFrame EVENT_COLUMNS avec contexte analyste |
| `feature_engineering.build_windows` | DataFrame normalisé et mêmes Settings | Arrondi inférieur UTC, groupement identité/fenêtre, compteurs | DataFrame WINDOW_COLUMNS, features int64, dates UTC |
| `pipeline.analyze` | Source, détecteur entraîné, Settings | Vérifie la compatibilité ; appelle les trois fonctions puis les moteurs existants | AnalysisResult : events, windows, results, alerts, imported_count |

Une erreur de validation rejette tout le document, y compris si l'événement
invalide n'est pas IAM. Les champs AWS supplémentaires sont tolérés. Les limites
sont 20 Mio pour le texte/fichier et 100 000 événements pour toutes les entrées.
Une liste vide est valide dans le chargeur ; le pipeline refuse une analyse vide
ou sans IAM avec une erreur explicite. Les dictionnaires déjà décodés passent la
validation des événements, pas une nouvelle analyse de syntaxe JSON.

Identité : ARN exact prioritaire, sinon `accountId:principalId`. Les sessions de
rôle restent distinctes. Les chaînes ne sont pas corrigées ou fusionnées
silencieusement. Le filtrage porte sur `iam.amazonaws.com`, pas sur le type
IAMUser : un rôle appelant IAM est également conservé.

Les fenêtres par défaut sont fixes de 15 minutes, [début, fin[, en UTC ; un
événement à 08:15 appartient à la fenêtre suivante. `floor` est ancré à l'époque
Unix, y compris pour les durées configurables. Aucune fenêtre vide n'est créée.
Les événements sont triés par date puis eventID ; ce second critère rend les
égalités temporelles déterministes. Les heures ouvrées sont [08:00, 19:00[ UTC,
sans distinction de jour de semaine. Les paramètres viennent de config/settings.json.

## Les sept caractéristiques, dans l'ordre du modèle

| Colonne | Calcul dans une identité/fenêtre |
|---|---|
| event_count | Nombre d'événements |
| unique_actions | Nombre de noms d'action distincts |
| failed_requests | Nombre d'événements avec errorCode non vide, quelle que soit l'erreur |
| sensitive_actions | Nombre d'événements dont l'action appartient à SENSITIVE_ACTIONS |
| unique_source_ips | Nombre de chaînes sourceIPAddress distinctes |
| off_hours_events | Nombre d'événements hors plage ouvrée UTC |
| privilege_changes | Nombre d'événements dont l'action appartient à PRIVILEGE_ACTIONS |

Les ensembles d'actions sont définis dans `src/config.py` et préservés. Une
opération échouée est néanmoins comptée dans sensitive_actions/privilege_changes
si son nom figure dans ces ensembles : ces compteurs mesurent les appels, pas
la confirmation d'un changement réussi. Les IP ne sont pas géolocalisées.
`event_ids` permet de retrouver les preuves ; ni cet identifiant, ni les labels,
ni l'ARN ne font partie des sept colonnes numériques envoyées au modèle.

## Exemple complet et reproductible

```json
{"Records": [{
  "eventTime": "2026-01-01T20:01:00+01:00",
  "eventSource": "iam.amazonaws.com",
  "eventName": "AttachUserPolicy",
  "eventID": "example-1",
  "sourceIPAddress": "192.0.2.1",
  "awsRegion": "us-east-1",
  "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::111122223333:user/alice"},
  "errorCode": "AccessDenied"
}]}
```

Le chargeur transforme l'heure en `2026-01-01T19:01:00+00:00`. Le prétraitement
conserve IAM, choisit l'ARN d'alice et marque sensible=true, privilège=true,
hors horaires=true. L'agrégation produit une seule ligne :

- identity : `arn:aws:iam::111122223333:user/alice`
- window_start : `2026-01-01T19:00:00+00:00`
- window_end : `2026-01-01T19:15:00+00:00`
- window_id : `arn:aws:iam::111122223333:user/alice|2026-01-01T19:00:00+00:00`
- event_ids : `["example-1"]`
- features dans l'ordre ci-dessus : `[1, 1, 1, 1, 1, 1, 1]`

Pour reproduire, enregistrer le JSON dans un fichier temporaire et appeler :

```python
from pathlib import Path
from src.config import Settings
from src.data_loader import load_events
from src.preprocessing import prepare_events
from src.feature_engineering import build_windows

settings = Settings()
events = prepare_events(load_events(Path("example.json")), settings)
print(build_windows(events, settings).to_string(index=False))
```

Cet exemple est aussi vérifié par `test_documented_example` ; ses compteurs ne
constituent pas une prédiction. Dans l'application, `analyze` transmet les vraies
fenêtres aux règles et au modèle entraîné, sans lire les labels.

## Phase 2 — moteur de règles

`src/rule_engine.py` reste un module de fonctions Python. `evaluate_rules(windows,
events_df, settings)` reçoit les fenêtres de `build_windows` et les événements
validés et normalisés de `prepare_events`. Il n'entraîne rien et ne lit pas les
labels. Les fenêtres doivent appartenir à ces mêmes événements : l'unicité des
eventID, l'identité et la délimitation temporelle sont établies en amont. Un
identifiant de preuve absent provoque une ValueError explicite. Le moteur ne
revalide pas des DataFrames arbitraires construits à la main.

Pour chaque fenêtre, le moteur récupère les événements par leurs eventID et les
trie par timestamp puis event_id. Il applique les quatre conditions suivantes :

| Règle | Condition par défaut, dans une seule identité/fenêtre | Preuves conservées | Valeurs observées |
|---|---|---|---|
| R01 | Au moins 3 tentatives de modification de privilèges | Toutes les tentatives marquées is_privilege, même échouées | privilege_changes |
| R02 | CreateAccessKey sans erreur, puis au moins 15 événements strictement postérieurs | Première création réussie et tous les appels strictement postérieurs | followup_events |
| R03 | Au moins 5 AccessDenied ou AccessDeniedException | Uniquement les événements portant exactement ces codes | access_denied |
| R04 | Au moins 2 IP distinctes et 1 tentative d'action sensible | Tous les événements de la fenêtre, pour justifier les deux conditions | unique_source_ips, sensitive_actions |

Les seuils sont inclusifs (`>=`) et viennent de `settings.rules`, chargé depuis
`config/settings.json` par défaut. Les noms, descriptions et sévérités sont dans
`RULE_DEFINITIONS`. R01/R02 ont la sévérité Élevée ; R03/R04 la sévérité Moyenne.
La liste des actions sensibles et de privilèges reste celle de `src/config.py`.

R02 ne parcourt plus toutes les créations : la première création réussie possède
le plus grand ensemble d'appels postérieurs. Si elle est sous le seuil, une
création ultérieure le sera aussi. Le tri départage les créations simultanées
par eventID, mais un appel au même timestamp ne compte jamais comme postérieur.
Les appels suivants peuvent échouer ou être eux-mêmes des créations de clé.
« Réussie » signifie ici absence d'errorCode ; le moteur ne vérifie ni la réponse
AWS ni l'utilisation effective de la nouvelle clé. Une séquence coupée à 10:15
ne déclenche pas R02 en combinant la fenêtre précédente avec la suivante.

`_alert` prépare un dictionnaire avec rule_id, name, description, severity,
condition, event_ids et observed. La sortie de `evaluate_rules` a une ligne par
fenêtre et quatre colonnes :

- `window_id` : clé de rattachement à la fenêtre ;
- `rule_anomaly` : vrai si au moins une règle déclenche ;
- `rule_ids` : identifiants déclenchés dans l'ordre R01, R02, R03, R04 ;
- `rule_alerts` : détail et preuves de chaque règle, au plus une alerte par règle.

Plusieurs règles peuvent déclencher sur la même fenêtre. `pipeline.analyze`
conserve ces détails dans `results`. Son tableau `alerts` fournit une ligne
récapitulative « Règles » par fenêtre détectée, avec les eventID de toute la
fenêtre ; les preuves spécifiques à chaque règle restent dans `rule_alerts`.
Cela évite de confondre une alerte récapitulative avec les preuves détaillées.

### Exemple à expliquer au professeur

Dans la fenêtre `[10:00, 10:15[` UTC du 2025-01-01, pour la même identité alice :

| eventID | Heure UTC | Action | errorCode | IP |
|---|---|---|---|---|
| e0 | 10:00:00 | CreateUser | AccessDenied | 192.0.2.1 |
| e1 | 10:00:01 | GetUser | absent | 192.0.2.2 |

Résultat calculé et vérifié par
`test_r04_counts_failed_sensitive_attempt_and_keeps_ip_evidence` :

```python
rule_anomaly = True
rule_ids = ["R04"]
# Dans l'alerte R04 :
event_ids = ["e0", "e1"]
observed = {"unique_source_ips": 2, "sensitive_actions": 1}
```

CreateUser est sensible même si l'appel échoue. Il n'est pas dans la liste des
modifications de privilèges de R01. Il n'y a pas de création de clé pour R02 et
un seul refus pour R03. R04 exprime la coexistence des deux IP et d'une tentative
sensible ; elle ne prouve ni une IP malveillante, ni une nouvelle IP historique,
ni une compromission.

Pour démontrer une détection combinée, le test
`test_all_rules_keep_separate_proofs_without_mutating_inputs` vérifie une fenêtre
qui déclenche les quatre règles avec leurs listes exactes d'eventID. Pour les
limites, `test_rules_do_not_combine_windows_or_identities` sépare la même activité
entre deux identités ou de part et d'autre de 10:15 : les événements ne sont
alors pas additionnés. Les tests de pipeline vérifient aussi que chaque preuve
appartient à l'identité et à l'intervalle de la fenêtre concernée.

## Phase 3 — Isolation Forest et calibration

Le module `src/anomaly_detector.py` contient une seule classe, `AnomalyDetector`,
qui regroupe la forêt apprise, son seuil, sa configuration et ses métadonnées.
Aucun nouveau framework, scaler ou transformateur n'a été ajouté.

| Fonction | Entrée | Traitement | Sortie |
|---|---|---|---|
| numeric_features | Fenêtres | Sélection des sept colonnes dans l'ordre FEATURE_COLUMNS, conversion float, refus des colonnes requises manquantes/dupliquées et des valeurs non finies ou négatives | DataFrame numérique sans identité ni label |
| preprocessing_contract / contract_hash | Settings | Décrit puis calcule l'empreinte des features, horaires, fenêtre, fuseau et ensembles d'actions | Dictionnaire de contrat et SHA-256 |
| AnomalyDetector.fit | Fenêtres normales train et validation, Settings | Apprend la forêt uniquement sur train ; calibre le seuil sur validation | Détecteur entraîné avec statistiques et métadonnées |
| AnomalyDetector.predict | Fenêtres à analyser | Calcule les scores réels et compare au seuil sauvegardé | window_id, anomaly_score, ml_anomaly, threshold |
| AnomalyDetector.save / load | Chemin local | Sauvegarde ou recharge forêt, seuil, configuration et métadonnées ; contrôle le format et la compatibilité au chargement | Fichier joblib et métadonnées JSON / détecteur chargé |
| scripts.train_model.train_model | Chemins train, validation, sortie | Vérifie labels et séparation, prépare les fenêtres, appelle fit et save | Détecteur avec provenance des fichiers |

### Qui contrôle les partitions ?

Le script d'entraînement exige un sidecar `*.labels.json` pour chaque partition.
Le dictionnaire `events` doit couvrir exactement les eventID du fichier. Chaque
`is_anomaly` doit être le booléen JSON `false` : ni `0`, ni la chaîne `"false"`,
ni `null` ne sont acceptés. Ces labels contrôlent la normalité des données ;
ils ne sont pas des entrées de la forêt. Le script exige des événements IAM,
une fin de train strictement antérieure au début de validation et aucun eventID
partagé. Les utilisateurs peuvent réapparaître dans les deux partitions : ce
sont les événements, pas les identités, qui doivent être distincts.

La méthode `fit` reçoit des fenêtres déjà préparées : elle contrôle les sept
features et exige au moins 20 fenêtres dans chacune des deux partitions. Elle
ne lit pas de labels et ne recontrôle pas la chronologie. Utiliser le script
pour appliquer le protocole complet. Le fichier test n'est pas nécessaire à
l'entraînement ; `test_training_needs_no_test_file_and_saves_provenance` le vérifie
avec des partitions temporaires et sans créer de fichier test.

### Apprentissage, score et seuil

La configuration conservée est : 200 arbres, au plus 256 fenêtres par arbre
(`min(256, nombre de fenêtres train)`), `random_state=42`, `contamination="auto"`
et un seul processus de calcul (`n_jobs=1`). La forêt est ajustée sur train
uniquement. Les sept compteurs sont utilisés sans normalisation supplémentaire.

Le score de l'application est `-model.score_samples(features)` : plus il est
élevé, plus la fenêtre est atypique. Il ne représente pas une probabilité de
compromission. L'application n'utilise pas `IsolationForest.predict` pour son
verdict : elle applique son seuil calibré séparément.

Sur les scores de validation normale, le seuil est calculé par :

```python
threshold = np.quantile(validation_scores, 1 - validation_fpr, method="higher")
ml_anomaly = anomaly_score > threshold
```

Avec un budget cible de 2 %, on retient donc le quantile 98 % supérieur. Le
verdict est strict : un score exactement égal au seuil reste normal. Si tous
les scores de validation sont identiques, aucune anomalie n'est forcée. Les
2 % sont une cible sur validation, pas une garantie sur le test ou des logs
réels. Modifier validation peut changer le seuil, mais pas les arbres : le
test `test_validation_changes_calibration_but_not_trained_forest` le vérifie.

### Modèle livré : exemple réellement calculé

Le modèle existant a été chargé et comparé au résultat de deux entraînements
en mémoire (ancien et nouveau code), sans remplacer le fichier livré :

- 529 fenêtres train et 179 fenêtres validation ;
- seuil : `0.6681558868592903` ;
- 3 fenêtres de validation signalées sur 179, soit environ 1,676 % ;
- pour `demo_b.json`, score : `0.7297348264776912`, donc `ml_anomaly=True`.

La fenêtre de cet exemple est
`arn:aws:iam::123456789012:user/analyst-03|2026-04-08T02:00:00+00:00`.
Ces valeurs sont observées avec les fichiers et le modèle actuels ; elles ne
sont pas codées dans les prédictions. Pour reproduire sans entraîner ni écrire :

```python
from pathlib import Path
from src.anomaly_detector import AnomalyDetector
from src.config import MODEL_PATH
from src.pipeline import analyze

model = AnomalyDetector.load(MODEL_PATH)
result = analyze(Path("data/demo_b.json"), model)
print(result.results[["window_id", "anomaly_score", "threshold", "ml_anomaly"]])
```

### Persistance et limites

Le joblib contient la forêt, le seuil, Settings et les métadonnées. Le JSON
voisin est une copie lisible pour l'inspection ; `load` lit les métadonnées
embarquées dans le joblib, pas ce JSON. Les métadonnées gardent les versions,
paramètres, nombres de fenêtres, définition du score, calibration, statistiques
normales et, via le script, noms/empreintes/dates des fichiers train/validation.

Le chargement refuse un paquet incomplet, des métadonnées de format inconnu,
un seuil non fini, une configuration invalide, une version scikit-learn
différente, une forêt non entraînée, un contrat de préparation incompatible
ou un ordre de features différent. Ces contrôles ne sont pas une validation
exhaustive d'un pickle arbitraire : joblib doit charger uniquement un artefact
local de confiance. Un fichier absent ou illisible conserve son erreur de
lecture. La version Python est enregistrée, sans contrôle d'égalité stricte.

Le contrat concerne le prétraitement, pas les seuils des règles. Une inférence
vide retourne les quatre colonnes attendues. Les colonnes supplémentaires sont
ignorées ; les chaînes convertibles en nombres restent acceptées, comme avant.
Les arbres, hyperparamètres, définition du score, calcul du seuil et décisions
sur les sept jeux livrés sont préservés. Les limites des données synthétiques
et les performances d'évaluation restent à traiter en phase 4.

## Phase 4 — évaluation et exports

L'unité des métriques est la paire **identité/fenêtre**, pas l'événement.
`src/evaluation.py` ne modifie ni les prédictions ni le seuil ML. Les labels
restent externes aux deux détecteurs.

| Fonction | Entrée | Traitement | Sortie |
|---|---|---|---|
| evaluate_independent_test | Chemins du test et des labels, détecteur et Settings | Analyse réelle, provenance train/validation, couverture exacte, validation des annotations IAM | analysis, EvaluationResult, labels |
| _validate_labels | Objet de vérité terrain | Structure, booléens stricts, scénarios uniques, dates UTC, correspondances des labels | Dictionnaires événements/scénarios normalisés |
| evaluate_results | Résultats par fenêtre et labels | Vérité par union des événements, confusion, erreurs et délais | EvaluationResult |
| _scenario_delays | Fenêtres annotées, scénarios et méthode | Première fin de fenêtre signalée par épisode suspect | Liste des délais et épisodes manqués |
| scripts.evaluate.run_evaluation | Test, labels, modèle, répertoire de sortie | Évaluation réelle puis sérialisation des tableaux et du résumé | EvaluationResult et sept fichiers |

### Contrôles et vérité terrain

Le test doit être strictement postérieur à la fin du train et de la validation,
et son SHA-256 doit différer de ceux enregistrés. Les métadonnées de provenance
sont obligatoires. La couverture des labels concerne tous les événements du
fichier importé ; les métriques portent seulement sur les événements IAM.

Pour chaque événement IAM analysé, l'identité et le timestamp doivent appartenir
au scénario annoncé. Les bornes d'un scénario sont inclusives : elles décrivent
ses événements du premier au dernier. Ce contrôle complète le chevauchement
scénario/fenêtre, insuffisant pour détecter une annotation temporelle incorrecte.
Les fenêtres restent semi-ouvertes `[début, fin[`. Les dates de scénario, labels
et références doivent être cohérents ; aucune annotation absente ne devient
implicitement normale.

`evaluate_results` peut évaluer un sous-ensemble de fenêtres avec un fichier de
labels plus large. Chaque événement évalué doit avoir un label et ne peut
apparaître qu'une fois. Un événement suspect suffit à rendre sa fenêtre suspecte.
Les épisodes absents de ce sous-ensemble ne sont pas comptés dans ses délais.
Cette fonction seule ne dispose pas des timestamps individuels : utiliser
`evaluate_independent_test` pour le contrôle complet des annotations IAM.

### Métriques et conventions

| Terme | Signification / formule |
|---|---|
| TP | Fenêtre réellement suspecte signalée |
| FP | Fenêtre réellement normale signalée |
| TN | Fenêtre réellement normale non signalée |
| FN | Fenêtre réellement suspecte non signalée |
| Précision | TP / (TP + FP) |
| Rappel | TP / (TP + FN) |
| F1 | 2 × précision × rappel / (précision + rappel) |
| FPR | FP / (FP + TN) |

Précision, rappel et F1 valent zéro quand leur dénominateur est nul. Le FPR est
absent si aucune fenêtre normale n'existe. Les matrices ont les lignes « vérité
terrain », les colonnes « prédiction », dans l'ordre Normal/Suspect :
`[[TN, FP], [FN, TP]]`. Les deux méthodes sont toujours comparées sur les mêmes
fenêtres. `errors` conserve une ligne par erreur et méthode avec FP ou FN et
les références des événements ; `labeled_results` conserve toutes les fenêtres.

Exemple calculable à la main, vérifié par `test_known_confusion_and_metrics` :

```text
Vérité :       suspect, suspect, normal, normal
Règles :       suspect, normal,  suspect, normal
Isolation F. : suspect, suspect, normal,  normal
```

Les règles ont TP=FP=TN=FN=1, donc précision=rappel=F1=FPR=0,5. Isolation Forest
a TP=2, TN=2, FP=FN=0, donc précision=rappel=F1=1 et FPR=0. Ce petit exemple de
test n'est pas un résultat expérimental livré.

### Délais et fichiers

Un délai concerne un **épisode suspect**, éventuellement réparti sur plusieurs
fenêtres : fin de sa première fenêtre signalée moins début du scénario.
Exemple : début à 10:02 et première fenêtre signalée se terminant à 10:30 →
28 minutes, même si les événements arrivent avant. Un épisode manqué garde
`detected=False` et un délai absent, jamais zéro. Les moyennes/médianes du résumé
concernent les épisodes détectés seulement. Cette mesure hors ligne exclut
livraison CloudTrail, ingestion et temps de calcul ; une alerte de fenêtre ne
prouve pas quel événement a causé la détection.

Le script écrit : metrics.csv, predictions.csv, errors.csv, detection_delays.csv,
confusion_matrices.json, evaluation.json et resultats.md. Les JSON refusent les
constantes NaN et utilisent null pour les valeurs absentes. Pour refaire une
vérification sans remplacer les rapports livrés :

```powershell
.\.venv\Scripts\python.exe -m scripts.evaluate --output-dir tmp/evaluation-verification
```

### Lancement et vérification globale du 16 novembre 2026

Les deux interfaces existantes ont été lancées et vérifiées :

- Streamlit : http://127.0.0.1:8501 ; lancement habituel avec Lancer_Streamlit.bat.
- HTML : http://127.0.0.1:8000 ; lancement habituel avec Lancer_CloudTrail_Sentinel.bat.

La suite complète couvre 225 cas. Dans le sandbox, 210 ont réussi et 15 tests
HTTP ont rencontré le blocage réseau WinError 10013 ; ces 15 ont tous réussi
lors d'une relance hors sandbox. Les tests Streamlit parcourent les cinq pages,
les quatre démonstrations, l'investigation et la mise à jour des analyses.
Les tests HTTP couvrent import JSON valide/invalide, export, évaluation et routes.

Vérification supplémentaire dans le navigateur : dashboard normal, chargement
réel de demo_b dans Streamlit, score 0.7297348264776912, téléchargement CSV
confirmé (une fenêtre, 30 événements), puis page d'évaluation. L'interface HTML
a affiché son dashboard et ses métriques d'évaluation. Les serveurs ont répondu
avec un état prêt. Cela vérifie les parcours décrits, sans prétendre garantir
toutes les entrées ou tous les environnements possibles. Aucune refonte de
l'interface n'a été réalisée pendant cette vérification.

## Interface principale : HTML simple (préférence actualisée)

L'utilisateur préfère désormais la version HTML sobre à la migration Streamlit.
Ouvrir http://127.0.0.1:8000 ou Lancer_CloudTrail_Sentinel.bat. `web/index.html`
définit les cinq vues, `web/style.css` leur présentation et `web/app.js` appelle
le serveur Python et affiche les résultats réels. Aucun framework frontend.
Les onglets sont Vue d’ensemble, Importer et analyser, Examiner les alertes,
Évaluation et Exemples. La préparation des données est repliée en pied de page.
Streamlit reste accessible séparément sur le port 8501.
