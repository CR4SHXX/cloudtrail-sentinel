# Progression de la reconstruction

## 2026-11-16 — Phase 1 terminée

Base inspectée : commit `c374d06`, dépôt local lié à
https://github.com/CR4SHXX/cloudtrail-sentinel ; arbre propre avant intervention.
Aucun commit ni push effectué. Phase 2 non commencée.

### Inspection et décisions

Lecture des quatre modules ciblés, de config.py, des tests preprocessing,
pipeline et dataset, ainsi que de la documentation existante. Le découpage
était déjà adapté : pas de réécriture de prepare_events ou analyze. La résolution
chemin/texte du chargeur reste conservée pour préserver ses formats d'entrée.
La duplication réelle concernait la construction et le typage des fenêtres
vides/non vides : désormais une petite fonction privée `_window_frame` suffit.

Défaut expliqué avant correction : json.loads acceptait NaN/Infinity/-Infinity,
y compris dans des champs supplémentaires, malgré le contrat JSON strict.
Ces constantes sont maintenant rejetées avec DataValidationError. C'est un
resserrement intentionnel des entrées invalides ; aucun jeu existant ne change.
Commentaires français ciblés, aucune dépendance ajoutée.

### Vérifications exécutées

Environnement : Windows, Python **3.11.15** de `.venv`. La tentative avec le
Python global 3.12 a échoué avant collecte : pytest absent. Aucun paquet installé.

Commande de référence et de vérification finale :

```powershell
.\.venv\Scripts\python.exe -m pytest tests/test_preprocessing.py tests/test_pipeline.py tests/test_dataset.py -q
```

- Avant modification : **41 passed in 14.65s**.
- Vérification intermédiaire : **57 passed in 13.86s**.
- Après tous les ajouts : **59 passed in 15.64s**.
- `git diff --check` : aucune erreur d'espacement ; avertissements Windows CRLF/LF seulement.

Les 18 cas supplémentaires couvrent syntaxe JSON cassée, constantes non JSON,
BOM UTF-8, fichier absent, limites taille/nombre, minuit et microsecondes,
offsets équivalents, bornes horaires, sessions/comptes distincts, répétitions
et sept compteurs, schéma vide, exemple documentaire et intégration pipeline.
Les tests existants couvrent notamment doublons, champs invalides, filtrage IAM,
fenêtres configurables, absence de fuite des labels et prédictions réelles.
Les fixtures entraînent un vrai modèle temporaire de 40 arbres pour les tests,
sans modifier le modèle sauvegardé ni les 200 arbres de la configuration.

Comparaison supplémentaire en mémoire : modules originaux chargés depuis
`git show HEAD:src/<module>.py`, puis comparaison des dictionnaires et
`pandas.testing.assert_frame_equal` sur événements et fenêtres, types inclus.
Le premier script de comparaison a échoué sur la résolution des annotations
Pydantic ; réexécuté avec les modules enregistrés dans sys.modules, il a réussi :

| Jeu existant | Événements IAM | Fenêtres | Résultat avant/après |
|---|---:|---:|---|
| train | 4809 | 529 | Identique |
| validation | 1604 | 179 | Identique |
| test | 2484 | 211 | Identique |
| demo_normal | 11 | 2 | Identique |
| demo_a | 16 | 1 | Identique |
| demo_b | 30 | 1 | Identique |
| demo_c | 60 | 1 | Identique |

### Préservé et limites

Données, labels, séparation chronologique train/validation/test, ensembles
d'actions, sept features, fenêtres 15 minutes, horaires UTC, règles, seuils,
Isolation Forest, rapports expérimentaux et frontend HTML inchangés. Les tests
de protocole régénèrent uniquement dans les répertoires temporaires de test.
Aucune évaluation expérimentale sauvegardée n'a été recalculée ou remplacée.

Pas de blocage pour la phase 1. La suite complète et les interfaces n'ont pas
été exécutées dans cette phase ; seul le périmètre indiqué est certifié ici.
Les données restent synthétiques et l'identité reste l'ARN exact, sessions
séparées. Les compteurs d'actions sensibles incluent les tentatives échouées,
comportement existant expliqué dans CODE_GUIDE. Les anciens documents décrivent
encore HTML comme interface principale ; leur harmonisation relève des phases
5/6. Le cahier des charges externe éventuel reste à confronter au projet.

### Reprise

Lire REBUILD_PLAN.md et CODE_GUIDE.md, puis cette progression. À la prochaine
demande, phase 2 uniquement : inspecter rule_engine.py et test_rules.py, établir
leur référence, vérifier les quatre règles, leurs seuils, frontières temporelles
et preuves eventID ; expliquer toute correction avant de l'appliquer. Ne pas
modifier le modèle, les données ou le frontend à cette occasion.

## 2026-11-16 — Phase 2 terminée

Phase autorisée par la demande « demare » après clôture de la phase 1. Les
modifications locales de phase 1 ont été conservées. Aucun commit ni push.
**État actuel : phases 1 et 2 terminées ; phase 3 non commencée.** Les consignes
de reprise de phase 1 ci-dessus sont historiques ; utiliser celles ci-dessous.

### Inspection et modifications

Inspection de rule_engine.py, test_rules.py, config.py/settings.json, de la
préparation des données, de pipeline.py, des tests d'intégration et du contrat
documentaire. Aucun défaut de détection constaté dans le flux normal validé.

Simplification ciblée de R02 : remplacer la boucle sur chaque création réussie
par la première création réussie dans l'ordre chronologique. C'est celle qui
maximise le nombre d'appels strictement postérieurs ; une clé plus tardive ne
peut pas déclencher si la première ne suffit pas. La concaténation conserve
un DataFrame, sans conversion Series/transposition. Les conditions, descriptions,
sévérités, seuils et preuves ne changent pas. Commentaires français sur cette
équivalence et docstring précisant le contrat des entrées.

La fabrique des tests de règles passe maintenant par load_events,
prepare_events et build_windows ; elle ne duplique plus une liste partielle
d'actions sensibles. Ajout de 20 cas de tests : plusieurs créations réussies,
seuils de R02 à 14/15/16, timestamps égaux et microseconde, appels postérieurs
échoués, séparation fenêtre/identité pour chacune des quatre règles, quatre
seuils personnalisés inclusifs, codes de refus exacts, R04 avec tentative
sensible échouée et déclenchement simultané des quatre règles. Vérification
des preuves exactes, de l'indépendance à l'ordre d'import et de l'absence de
mutation des entrées. Renforcement des quatre démonstrations pipeline pour
vérifier le rattachement des preuves à la fenêtre, son identité et ses bornes.

### Tests exécutés et résultats réels

Même environnement `.venv`, Python 3.11.15 ; aucune dépendance ajoutée.

```powershell
# Référence avant modification de phase 2
.\.venv\Scripts\python.exe -m pytest tests/test_rules.py tests/test_pipeline.py -q
# Nouveaux cas vérifiés sur le moteur encore inchangé
.\.venv\Scripts\python.exe -m pytest tests/test_rules.py -q
# Vérification finale après simplification, phases 1 et 2 et intégration
.\.venv\Scripts\python.exe -m pytest tests/test_rules.py tests/test_pipeline.py tests/test_preprocessing.py tests/test_dataset.py -q
```

- Référence : **23 passed in 9.06s**.
- Tests de règles enrichis, avant simplification : **31 passed in 3.13s**.
- Vérification finale : **90 passed in 14.46s**.
- `git diff --check` : aucune erreur ; avertissements CRLF/LF sur les fichiers de tests Windows.

Comparaison indépendante : chargement en mémoire de l'ancien moteur via
`git show HEAD:src/rule_engine.py`, puis `pandas.testing.assert_frame_equal`
entre anciens/nouveaux résultats pour les sept jeux existants. Comparaison de
**toutes** les colonnes, dont rule_alerts (textes, observed et event_ids), pas
seulement du verdict. Aucun fichier de données ou de résultat n'est réécrit.

| Jeu | Fenêtres | Fenêtres signalées | Déclenchements par règle | Avant/après |
|---|---:|---:|---|---|
| train | 529 | 14 | R01=13, R04=3 | Identique |
| validation | 179 | 12 | R01=12 | Identique |
| test | 211 | 28 | R01=12, R02=8, R03=8, R04=14 | Identique |
| demo_normal | 2 | 0 | Aucun | Identique |
| demo_a | 1 | 1 | R01=1, R04=1 | Identique |
| demo_b | 1 | 1 | R02=1, R04=1 | Identique |
| demo_c | 1 | 1 | R03=1 | Identique |

Les totaux par règle peuvent dépasser le nombre de fenêtres signalées car les
règles se cumulent. Ces nombres sont des comptes d'alertes, pas des métriques de
précision. Les faux positifs possibles sur les activités normales restent
présents ; aucun résultat « parfait » n'a été imposé.

### Préservé, limites et prochaine phase

Seuils R01=3, R02=15, R03=5 et R04=2 IP ; configuration, données, labels,
partitions, modèles, rapports expérimentaux et interfaces inchangés. Aucune
modification du pipeline de production. CODE_GUIDE décrit les entrées/sorties,
chaque règle, les preuves, la simplification et un exemple R04 vérifié.

Aucun blocage. Le moteur suppose les événements validés et fenêtres construites
par la phase 1. R02 est limitée à une fenêtre et une identité exactes ; elle ne
prouve pas l'utilisation de la clé. R01/R04 incluent les tentatives échouées.
R04 ne représente pas une réputation d'IP. La suite globale et les interfaces
n'ont pas été exécutées dans cette phase ; les résultats ci-dessus couvrent
uniquement les suites nommées.

À la prochaine demande, commencer **phase 3 uniquement** : inspecter
anomaly_detector.py, scripts/train_model.py, les métadonnées du modèle et
les tests ML ; établir une référence ; vérifier les sept entrées numériques,
l'entraînement train, la calibration validation, la prédiction réelle et la
compatibilité de sauvegarde/chargement. Préserver les hyperparamètres, seuils,
jeux de données et résultats expérimentaux ; ne pas réentraîner ou remplacer
les artefacts existants sans nécessité explicitée. Ne pas commencer la phase 3
automatiquement.

## 2026-11-16 — Phase 3 terminée

Phase autorisée par « commence ». **État actuel : phases 1 à 3 terminées ; phase
4 non commencée.** Les instructions de reprise des entrées précédentes sont
historiques. Modifications locales des phases 1/2 conservées ; aucun commit/push.

### Inspection et corrections expliquées avant modification

Inspection de anomaly_detector.py, scripts/train_model.py, test_model.py,
config.py/settings.json, des métadonnées livrées et des points d'intégration
pipeline/test indépendant. L'algorithme existant était simple et correct pour
les données valides : pas de remplacement de l'apprentissage ou de la calibration.

Deux familles de défauts reproduites et corrigées :

- `numeric_features` acceptait une colonne event_count dupliquée et produisait
  huit colonnes au lieu de sept. Les features requises dupliquées sont désormais
  rejetées explicitement avant leur conversion.
- Le chargement d'un paquet incomplet pouvait lever AttributeError/KeyError/
  TypeError ; une configuration invalide exposait directement l'erreur Pydantic.
  Présence des clés, type des métadonnées, conversion seuil/configuration et
  état entraîné sont maintenant contrôlés avec des ValueError explicites.
  `check_is_fitted` et NotFittedError viennent de scikit-learn déjà installé.

Renommage de `identity_sets` en `event_id_sets` dans le script : la séparation
porte sur les événements, pas sur les utilisateurs. Commentaires français sur
ce choix, le contrat de fit et les égalités au seuil. Aucun découpage artificiel
ni abstraction supplémentaire ; aucune dépendance ajoutée.

### Tests et vérifications réelles

Environnement conservé : Python 3.11.15, scikit-learn 1.6.1 dans `.venv`.

```powershell
# Référence avant modification
.\.venv\Scripts\python.exe -m pytest tests/test_model.py tests/test_pipeline.py tests/test_independent_test.py -q
# Régressions ajoutées, exécutées avant correction
.\.venv\Scripts\python.exe -m pytest tests/test_model.py -q
# Vérification finale des phases 1 à 3 et de l'intégration
.\.venv\Scripts\python.exe -m pytest tests/test_model.py tests/test_training.py tests/test_pipeline.py tests/test_independent_test.py tests/test_preprocessing.py tests/test_rules.py tests/test_dataset.py -q
```

- Référence : **34 passed in 25.39s**.
- Avant correction, tests ML enrichis : **6 failed, 26 passed in 10.55s**. Les
  échecs reproduisaient la colonne dupliquée et cinq cas de chargement invalide
  (dont le message non pédagogique de configuration). Ils sont tous corrigés.
- Vérification finale : **147 passed in 34.20s**.
- `git diff --check` sans erreur ; avertissements CRLF/LF Windows uniquement.

`test_model.py` comporte désormais 32 cas (13 auparavant). Nouveaux contrôles :
minimum de 20 sur les deux partitions, sous-échantillonnage plafonné, ordre des
sept features, non-mutation, indépendance des arbres vis-à-vis de validation,
égalité de scores, sauvegarde sans entraînement et paquets incompatibles.

Nouveau `test_training.py` : 16 cas sur le script réel. Vérifie normalité stricte
des labels, couverture exacte, chronologie (égalité aux bornes comprise),
absence d'eventID partagé, partition IAM vide, sidecar obligatoire, provenance
sauvegardée et entraînement possible sans fichier test. Un rejet de partition
ne remplace pas un modèle préexistant. Les fichiers créés sont temporaires.
Les fixtures ML courantes utilisent 40 arbres ; le script réel conserve les
200 arbres configurés. Aucun modèle fictif ne remplace les prédictions.

### Comparaison avant/après et modèle livré

Ancien module chargé en mémoire avec `git show HEAD:src/anomaly_detector.py`.
Deux entraînements réels de 200 arbres (ancien/nouveau), uniquement en mémoire,
sur train/validation existants ; comparaison des métadonnées complètes, seuils
et DataFrames de prédiction. Comparaison supplémentaire avec le modèle livré,
chargé par l'ancien et le nouveau code : tous les scores et verdicts identiques.
Aucune sauvegarde de ces entraînements dans models/.

| Jeu | Fenêtres | Alertes ML | Comparaison complète |
|---|---:|---:|---|
| train | 529 | 9 | Identique |
| validation | 179 | 3 | Identique |
| test | 211 | 25 | Identique |
| demo_normal | 2 | 0 | Identique |
| demo_a | 1 | 1 | Identique |
| demo_b | 1 | 1 | Identique |
| demo_c | 1 | 1 | Identique |

Seuil inchangé : **0.6681558868592903**. FPR observé sur validation normale :
**0.01675977653631285**, soit 3/179. Exemple réel demo_b : score
**0.7297348264776912**, verdict vrai. Ces comptes ne remplacent pas les métriques
expérimentales ; aucun rapport n'a été recalculé ou réécrit.

Vérification de préservation : les 17 fichiers data/models correspondent à HEAD.
La comparaison initiale octet par octet a signalé les fins de ligne Windows des
JSON ; après vérification explicite, les 16 fichiers texte ne diffèrent que par
CRLF/LF. Le modèle binaire est strictement identique. Les SHA-256 des fichiers
train/validation correspondent aussi à la provenance embarquée existante.
SHA-256 du modèle :
`c32af0a5bfcb9836319e3315d85b2f5c902e73bc9e461a90ed14a4686b7aa7cc`.

### Préservé, limites et reprise

Données, labels, partitions, ensembles d'actions, sept features, hyperparamètres,
seuil, règles, modèle livré, rapports et interfaces préservés. Pas de blocage.
Le plan et CODE_GUIDE décrivent désormais le rôle des labels de train/validation
(contrôle de normalité, jamais features), les responsabilités du script et de
fit, la calibration, la persistance et un exemple réellement calculé.

`fit` suppose des partitions normales déjà contrôlées ; utiliser train_model
pour les garanties sur les fichiers. Les contrôles joblib ne rendent pas sûr un
pickle non fiable. La suite complète et les interfaces n'ont pas été exécutées.
Aucune promesse sur des journaux réels ne découle de ces jeux synthétiques.

À la prochaine demande, **phase 4 uniquement** : inspecter src/evaluation.py,
scripts/evaluate.py et leurs tests ; établir la référence ; vérifier les unités
identité/fenêtre, les labels, métriques, erreurs, délais et contrôles du test
indépendant. Préserver les résultats expérimentaux existants et expliquer toute
correction avant de l'appliquer. Ne pas commencer cette phase automatiquement.

## 2026-11-16 — Phase 4 et vérification globale terminées

Phase autorisée par « commence », puis étendue explicitement à la vérification
globale et au lancement : « complete ce qu'il faut faire et puis lance le projet
et verifie si tous fonctionne bien ». **Phases 1 à 4 terminées.** La migration
Streamlit et l'harmonisation finale (phases 5/6) restent distinctes et ne sont
pas déclarées accomplies par les tests. Aucun commit ni push.

### Inspection et changements

Lecture de src/evaluation.py, scripts/evaluate.py, tests d'évaluation/test
indépendant/pipeline et rapports livrés. Les formules et unités étaient correctes.
Défaut reproduit et expliqué avant correction : remplacer la fin d'un épisode
par son début restait accepté malgré des événements ultérieurs, car seul le
chevauchement avec sa fenêtre était vérifié. evaluate_independent_test vérifie
maintenant l'identité et les bornes inclusives de chaque événement IAM contre
son scénario. Les annotations livrées satisfont ce contrôle.

Contrôles explicites des colonnes dupliquées, références eventID mal typées,
dictionnaire de labels nul et provenance mal structurée. Ces entrées provoquaient
une erreur technique ou un diagnostic imprécis. Extraction du calcul des délais
dans `_scenario_delays` pour séparer épisodes et métriques par fenêtre. L'ensemble
des eventID connus est calculé une fois plutôt qu'à chaque fenêtre. Aucun
changement des formules, prédictions, seuils ou formats d'export ; le script
d'export existant est conservé.

### Tests exécutés

```powershell
# Référence initiale
.\.venv\Scripts\python.exe -m pytest tests/test_evaluation.py tests/test_independent_test.py tests/test_pipeline.py -q
# Nouveaux tests avant correction
.\.venv\Scripts\python.exe -m pytest tests/test_evaluation.py tests/test_independent_test.py -q --tb=short
# Vérification ciblée après correction
.\.venv\Scripts\python.exe -m pytest tests/test_evaluation.py tests/test_independent_test.py tests/test_pipeline.py -q
# Suite globale demandée
.\.venv\Scripts\python.exe -m pytest -q --junitxml=tmp/phase4-full-tests.xml
# Relance des tests HTTP hors restriction réseau
.\.venv\Scripts\python.exe -m pytest tests/test_web_app.py -q -k http --junitxml=tmp/phase4-http-tests.xml
```

- Référence : **35 passed in 22.72s**.
- Avant correction : **8 failed, 44 passed in 30.41s**. Échecs attendus sur
  annotations temporelles, structures invalides et messages d'erreur.
- Après correction : **64 passed in 61.17s**.
- Suite globale : **210 passed, 15 failed in 90.81s**. Les 15 échecs sont des
  PermissionError WinError 10013 sur les sockets locaux dans le sandbox.
- Relance HTTP avec autorisation d'exécution hors sandbox : **15 passed,
  13 deselected in 7.13s**. Aucun échec fonctionnel restant : **225 cas validés
  au total**, en deux exécutions pour la vérification globale.

Les 29 cas supplémentaires couvrent booléens stricts des prédictions, fenêtres
invalides, eventID invalides, colonnes dupliquées, toutes les prédictions fausses,
délais multi-fenêtres non triées, sous-ensemble d'évaluation, frontières
semi-ouvertes, provenance/labels invalides, dates réelles hors scénario et
exports sur test, démo normale et démo entièrement suspecte. Les exports sont
vérifiés pour leur schéma, comptes, matrices, JSON strict et valeurs absentes.

### Préservation des résultats

Comparaison en mémoire avec le module original obtenu par
`git show HEAD:src/evaluation.py` : les quatre tableaux metrics, labeled_results,
delays et errors sont strictement identiques sur test et les quatre démos.
Les sept rapports recalculés dans `tmp/phase4-report-comparison` sont identiques
aux rapports livrés après normalisation CRLF/LF. Les empreintes de 39 fichiers
existants data/models/reports étaient identiques avant/après cette comparaison.
Les rapports livrés n'ont pas été écrasés.

| Méthode | TP | FP | TN | FN | Précision | Rappel | F1 | FPR |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Règles | 24 | 4 | 177 | 6 | 0,857143 | 0,8 | 0,827586 | 0,022099 |
| Isolation Forest | 24 | 1 | 180 | 6 | 0,96 | 0,8 | 0,872727 | 0,005525 |

211 fenêtres évaluées, dont 30 suspectes ; résultats inchangés, pas de suppression
des faux positifs ou faux négatifs. Données, labels, modèle et interfaces intacts.

### Lancement et vérification navigateur

Premier essai de processus en arrière-plan dans le sandbox non persistant ;
relance dans des sessions suivies et lancement local hors restriction pour
Streamlit. Aucune modification système ou de pare-feu.

Interfaces actives, liées uniquement à 127.0.0.1 :

- http://127.0.0.1:8501 — Streamlit ; endpoint /_stcore/health répond `ok`.
- http://127.0.0.1:8000 — HTML ; /api/status répond ready=true, window_minutes=15.

Navigation réelle dans le navigateur intégré : dashboard normal des deux
interfaces, bouton de démo B dans Streamlit (30 événements, score réel
0.7297348264776912), export CSV téléchargé puis relu et contrôlé, page d'évaluation
Streamlit rendue sans exception, métriques et matrices HTML conformes. Le CSV
est dans `C:/Users/redar/Downloads/sentinel_resultats.csv`. Capture de vérification
locale : `tmp/phase4-streamlit-evaluation.jpg`. Les deux onglets ont été conservés
pour l'utilisateur. Les tests automatisés couvrent aussi imports valides/invalides,
quatre démos, cinq pages Streamlit, investigation, routes et exports HTTP.

### Limites et reprise

Pas de blocage restant pour les parcours vérifiés. L'évaluation directe de
fenêtres ne possède pas les timestamps individuels : la validation complète
des événements IAM exige evaluate_independent_test. Les événements non IAM
sont exclus des métriques et des contrôles temporels individuels. Les limites
sur données synthétiques, délais hors ligne et confiance dans joblib demeurent.

La prochaine phase de reconstruction est **phase 5 : Streamlit comme frontend
principal**, puis phase 6 pour l'harmonisation documentaire et la soutenance.
Les interfaces existantes ont été vérifiées, pas migrées. Relire ce journal et
REBUILD_PLAN avant de continuer. Les modifications restent locales, non commitées.

## Préférence frontend — 16 novembre 2026

L'utilisateur demande une interface très simple, éventuellement uniquement HTML,
et confirme de continuer. Cette demande remplace la cible Streamlit principale
et autorise la modification du frontend HTML auparavant préservé. L'interface
principale est donc web/index.html avec web/style.css et web/app.js ; Streamlit
reste disponible en option sans changement.

Fond blanc, compteurs sans cartes décoratives, verdicts en texte, navigation
courte, noms explicites des démos et préparation des données dans un détail
replié. Seuls HTML et CSS modifiés ; JavaScript, backend et prédictions conservés.
Pas de framework ou dépendance ajouté.

Vérification : `python -m pytest tests/test_web_app.py -q` via .venv et hors
restriction réseau : **28 passed in 13.21s**. Contrôle navigateur sur localhost:8000 :
vue d'ensemble, onglet Exemples et démo B (30 événements, score 0,7297,
R02/R04) fonctionnels. L'harmonisation documentaire finale reste en phase 6.
