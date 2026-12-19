# CloudTrail Sentinel

## Livrables du projet 13

- [Rapport de soutenance à consulter en priorité](output/pdf/Rapport_Projet13_v2.pdf) et [sources LaTeX](output/Sources_Projet13_v2.zip)
- [PowerPoint animé avec notes orales](output/CloudTrail_Sentinel_EMSI.pptx) et [version HTML hors ligne](output/Soutenance_CloudTrail_Sentinel.html)
- [Protocole de démonstration](docs/soutenance.md) et [résultats expérimentaux](reports/resultats.md)

**Détection intelligente d'anomalies IAM dans des journaux AWS CloudTrail simulés.** Projet académique Python 3.11, module Intelligence Artificielle pour la Cybersécurité, 5e année d'ingénierie cybersécurité à l'EMSI.

L'application compare quatre règles explicites à un véritable **Isolation Forest** entraîné sur des comportements normaux. Elle permet d'importer des événements, d'investiguer les fenêtres signalées et de mesurer les performances sur un test indépendant. Une anomalie statistique constitue un signal à examiner, jamais une preuve de compromission.

L'interface principale utilise **HTML, CSS et JavaScript natifs**, avec un serveur Python local. Ses textes sont limités aux libellés du cahier des charges et aux valeurs calculées : aucun service de génération de texte n'est appelé. L'interface Streamlit initiale reste disponible séparément.

![Dashboard HTML](reports/screenshots/html_dashboard.png)

## Objectifs et contexte

Les permissions IAM gouvernent l'accès aux ressources AWS. Une succession de changements de politiques, une création de clé suivie d'un pic d'activité ou des refus d'accès répétés peuvent mériter une investigation. CloudTrail fournit le contexte des appels API : identité, action, horodatage, IP, paramètres et erreur éventuelle. Ce laboratoire reproduit ce format sans effectuer aucun appel AWS.

L'objectif est de comprendre les différences entre une baseline traçable et une détection statistique, d'observer leurs erreurs et de présenter une expérience reproductible sur un PC étudiant. Aucun compte AWS, service payant, LLM, GPU, Docker ou serveur de base de données n'est nécessaire. Après installation des dépendances, tout fonctionne localement.

## Architecture et fichiers

```text
JSON -> validation Pydantic -> normalisation UTC -> identité x fenêtre de 15 min
                                                   |
                                      sept caractéristiques numériques
                                                   |
                                    règles / Isolation Forest
                                                   |
                               dashboard, investigations, exports CSV

Labels séparés --------------------------------> évaluation uniquement
```

```text
web_app.py                      serveur HTTP local et accès au pipeline
web/                            interface HTML/CSS/JavaScript, cinq onglets
app.py                          interface Streamlit initiale, facultative
config/settings.json            fenêtres, horaires, règles et hyperparamètres
data/                           train, validation, test, démonstrations et labels
src/data_generator.py           logs déterministes et scénarios
src/data_loader.py              validation JSON, erreurs explicites
src/preprocessing.py            identité, dates et périmètre IAM
src/feature_engineering.py      agrégation comportementale
src/rule_engine.py              R01 à R04 et événements justificatifs
src/anomaly_detector.py         apprentissage, calibration, joblib, inférence
src/pipeline.py                 traitement partagé CLI / interface
src/evaluation.py               métriques, erreurs et délais
scripts/                        génération, entraînement, évaluation, rapport
models/                         modèle entraîné et métadonnées lisibles
tests/                          tests unitaires, intégration et interface
reports/                        résultats calculés et provenance
docs/                           architecture, pédagogie et soutenance
output/pdf/                     rapport académique de dix pages
```

Le [contrat détaillé des modules](docs/architecture.md) fixe le flux et les unités d'analyse. Le [guide pédagogique](docs/guide_pedagogique.md) explique chaque composant avec un exemple d'entrée/sortie et une réponse orale pour le jury.

## Installation Windows

Prérequis : **Python 3.11 64 bits** installé et accessible avec `py -3.11` (ou `python`). Ouvrir PowerShell dans le dossier du projet. La première installation nécessite Internet.

```powershell
py -3.11 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m scripts.bootstrap
.\.venv\Scripts\python.exe web_app.py --open
```

L'activation de l'environnement est facultative : toutes ces commandes appellent directement son interpréteur et n'exigent pas de modifier la politique d'exécution de PowerShell. L'interface HTML est accessible à [localhost:8000](http://localhost:8000). Le serveur écoute uniquement sur `127.0.0.1`. Ouvrir l'adresse locale dans le navigateur, plutôt que le fichier `web/index.html` directement, afin de permettre les appels au pipeline Python.

Pour automatiser l'installation : exécuter `powershell -ExecutionPolicy Bypass -File .\Installer.ps1` depuis le dossier du projet. Ce contournement est limité à ce processus et ne change pas la politique du système. Pour les lancements suivants, **double-cliquer sur `Lancer_CloudTrail_Sentinel.bat`**. Fermer la console ou utiliser Ctrl+C pour arrêter le serveur.

Pour utiliser l'interface Streamlit initiale, double-cliquer sur `Lancer_Streamlit.bat`, puis ouvrir [localhost:8501](http://localhost:8501). Les deux interfaces appellent les mêmes fonctions de détection.

Les données et le modèle préproduits sont inclus. Si le modèle provient d'une autre version de scikit-learn, réexécuter `scripts.bootstrap`. Il n'est pas nécessaire d'installer AWS CLI ou de configurer des identifiants. Le dossier `.venv` et l'interpréteur `.runtime` de cette machine sont exclus du dépôt et doivent être recréés sur une autre machine.

Le lanceur Windows et la commande Python utilisent tous deux le port 8000. Si le port est occupé, fermez l’ancienne instance avec Ctrl+C dans sa console ou lancez `.\.venv\Scripts\python.exe web_app.py --port 8013 --open` pour utiliser un autre port.

## Reproduire chaque phase séparément

```powershell
# 1. Génération déterministe, aucune prédiction prédéfinie
.\.venv\Scripts\python.exe -m scripts.generate_data --seed 42

# 2. Apprentissage train normal et calibration validation normale
.\.venv\Scripts\python.exe -m scripts.train_model

# 3. Évaluation sur le test temporellement ultérieur
.\.venv\Scripts\python.exe -m scripts.evaluate

# 4. Tests réels
.\.venv\Scripts\python.exe -m pytest -q

# 5. Reconstruction facultative du rapport PDF
.\.venv\Scripts\python.exe -m pip install -r requirements-docs.txt
.\.venv\Scripts\python.exe -m scripts.build_report
```

`scripts.bootstrap` effectue les trois premières étapes. Dans l’interface HTML, **Entraîner le modèle** utilise les fichiers d’entraînement et de validation déjà présents. **Générer et analyser** crée une simulation en mémoire avec le modèle enregistré. Si les fichiers de données manquent, relancez la commande de préparation complète. L'interface Streamlit conserve son bouton **Générer, entraîner et évaluer**. Un changement de durée des fenêtres, d'horaires ou de liste de caractéristiques exige un réentraînement ; le contrat sauvegardé empêche une inférence silencieusement incompatible. Pour tester une autre graine, utiliser `scripts.generate_data --seed N`, puis entraîner et évaluer ; bootstrap revient volontairement à la graine 42.

## Source et conditions d’utilisation des données

Le binôme génère les [données de laboratoire](data/) avec le [générateur Python](src/data_generator.py) et le [script de préparation](scripts/generate_data.py). Le [format CloudTrail d’AWS](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-record-contents.html) sert de référence pour la structure. Le [manifeste](data/manifest.json) précise la graine, les effectifs et les empreintes des fichiers.

Ces scénarios fictifs servent aux exercices, à la soutenance et à la reproduction locale des mesures. Pour comparer deux essais, conservez la graine, les partitions et les fichiers d’étiquettes associés. Les fréquences observées décrivent le simulateur. Pour une redistribution au-delà de ce cadre pédagogique, consultez les auteurs du projet. Les journaux importés par un utilisateur restent soumis aux conditions de leur source.

| Champ JSON | Format et usage |
|---|---|
| `Records` | Tableau d’événements du journal simulé |
| `eventID`, `eventTime` | Identifiant texte unique et date ISO 8601 avec fuseau, convertie en UTC |
| `eventSource`, `eventName`, `awsRegion`, `sourceIPAddress` | Chaînes décrivant le service, l’opération, la région et la source |
| `userIdentity` | Objet avec type et ARN ou couple compte/principal |
| `errorCode` | Texte facultatif servant au décompte des échecs |
| `*.labels.json` | Pour chaque identifiant, booléen `is_anomaly` et chaînes `scenario_id`, `scenario_type`. Les étiquettes restent à part des entrées du modèle. |

## Dataset et scénarios

Les fichiers suivent un sous-ensemble du format CloudTrail : `Records`, `eventTime`, `eventSource`, `eventName`, `awsRegion`, `sourceIPAddress`, `userAgent`, `userIdentity`, `requestParameters`, `responseElements`, `eventID` et éventuellement `errorCode`. Tous les noms, comptes et IP sont fictifs ; les plages IP sont réservées à la documentation. Il s'agit de simulations d'intentions, pas de traces d'attaques réelles.

Avec la graine 42 :

| Partition | Événements | Sessions générées | Usage |
|---|---:|---:|---|
| Train | 4 809 | 529 | 14 jours, normal uniquement |
| Validation | 1 604 | 179 | 5 jours ultérieurs, normal uniquement |
| Test | 2 484 | 211 | 5 jours ultérieurs, dont 30 sessions suspectes |

Ces volumes concernent cette graine ; `data/manifest.json` donne les valeurs et SHA-256 réellement générés. Les identités persistent entre les partitions pour représenter un suivi dans le temps, mais aucun événement ou épisode n'est partagé. Le test n'est jamais utilisé pour entraîner le modèle ni choisir son seuil.

- **A - Privilèges :** changements de politiques rapprochés ; permet de comparer une condition de sécurité explicite et un comportement rare.
- **B - Clé d'accès :** création d'une clé puis appels IAM rapprochés ; introduit une séquence temporelle et un changement de contexte.
- **C - Volume IAM :** nombreuses actions, refus d'accès et activité hors horaires ; teste les anomalies de fréquence et de diversité.

Le test comprend dix épisodes par famille, dont des variantes subtiles. Les normaux incluent administration autorisée, pics légitimes et rotation d'IP. Certains comportements se recouvrent volontairement : des erreurs de détection sont attendues. Les quatre démonstrations `demo_normal.json`, `demo_a.json`, `demo_b.json`, `demo_c.json` sont distinctes du test.

Les labels sont conservés exclusivement dans `*.labels.json` : correspondance `eventID` / intention simulée et chronologie des épisodes. Une fenêtre est positive si elle contient au moins un événement étiqueté suspect. Les fichiers de labels ne sont jamais transmis aux moteurs de détection ; le script d'entraînement vérifie simplement que les deux partitions prévues comme normales le sont bien.

## Prétraitement et caractéristiques

La validation rejette entièrement un document mal formé, les dates sans fuseau, les identités ambiguës et les eventID dupliqués. Les champs AWS supplémentaires sont acceptés. Les événements hors `iam.amazonaws.com` sont exclus explicitement. Les dates sont converties en UTC et triées.

L'identité est l'ARN exact ou, si absent, `accountId:principalId`. Chaque groupe correspond à une identité et à une fenêtre UTC fixe semi-ouverte `[début, fin[`. Aucune fenêtre vide n'est créée. Les horaires normaux, de 8 h à 19 h UTC, sont une hypothèse du laboratoire, pas le fuseau local du PC.

| Feature | Ce qu'elle mesure |
|---|---|
| `event_count` | Volume d'appels IAM |
| `unique_actions` | Diversité des opérations |
| `failed_requests` | Appels portant un `errorCode` non vide |
| `sensitive_actions` | Tentatives d'actions sensibles définies dans `src/config.py` |
| `unique_source_ips` | Diversité des IP dans la fenêtre |
| `off_hours_events` | Appels hors plage ouvrée UTC |
| `privilege_changes` | Tentatives de modification des permissions |

Le modèle reçoit uniquement ces sept colonnes, par une liste blanche commune à l'apprentissage et à l'inférence. Ni ARN, ni IP brute, ni eventID, ni label n'entre dans ses variables. L'identité sert au regroupement et à l'investigation. Les arbres n'exigent pas de standardisation de ces compteurs.

## Les deux moteurs

| Règle | Condition par défaut, dans une même fenêtre | Sévérité |
|---|---|---|
| R01 | Au moins 3 modifications de permissions, réussies ou tentées | Élevée |
| R02 | Clé créée avec succès, puis au moins 15 appels strictement postérieurs | Élevée |
| R03 | Au moins 5 `AccessDenied` / `AccessDeniedException` | Moyenne |
| R04 | Au moins 2 IP distinctes et une action sensible | Moyenne |

Chaque alerte conserve son identifiant, sa condition, sa description, ses observations et les eventID justificatifs. R04 mesure une diversité intra-fenêtre ; elle ne connaît pas la réputation d'une IP ni son caractère historiquement nouveau. R02 ne prouve pas que les appels suivants ont utilisé la clé créée. Les seuils sont réglables dans `config/settings.json`. Seule l'interface Streamlit initiale propose aussi un réglage temporaire dans sa barre latérale.

**Isolation Forest** apprend une distribution globale des fenêtres normales. Des arbres effectuent des coupures aléatoires ; les observations atypiques s'isolent généralement en moins de coupures. Les paramètres de ce laboratoire sont `n_estimators=200`, `max_samples=min(256, n_train)`, `contamination='auto'`, `random_state=42`, `n_jobs=1`.

Le score affiché est **`-model.score_samples(X)`**, donc plus élevé pour une activité plus atypique. Le seuil final est le quantile supérieur 98 % des scores d'une validation normale indépendante (`numpy.quantile(..., method='higher')`). Une fenêtre est signalée si **score > seuil**. Ce choix vise un budget de 2 % de faux positifs sur la validation normale ; il ne garantit pas ce taux sur le test ou en production. L'offset interne défini par `contamination='auto'` n'est pas utilisé pour nos verdicts.

L'entraînement est non supervisé. Les labels servent à évaluer les prédictions et à contrôler la construction du laboratoire. Le score n'est pas calibré comme une probabilité d'attaque. Le tableau des caractéristiques observées et des médianes normales contextualise la fenêtre ; il ne démontre pas la causalité de la décision. Le modèle ne construit pas de profil personnalisé par utilisateur et ne reconnaît pas la sémantique d'une politique IAM.

Le fichier joblib est chargé uniquement depuis le chemin local du projet ; n'y placer que des modèles de confiance. L'interface importe du JSON, jamais des modèles envoyés par un utilisateur.

## Interface et démonstration

La page HTML regroupe cinq onglets. Elle n'utilise ni framework JavaScript, ni CDN, ni modèle de langage. Le serveur `web_app.py` utilise `http.server`, fourni avec Python ; aucun paquet supplémentaire n'est nécessaire.

1. **Dashboard** : volumes, identités, fenêtres signalées, alertes par méthode, chronologie et répartition.
2. **Analyse des événements** : import JSON, validation, jeu fourni, résultats par méthode et filtres.
3. **Investigation des alertes** : fenêtre, ARN, événements, IP, règles justifiées, score ML et sept compteurs.
4. **Évaluation des modèles** : même test indépendant, métriques et confusion, délais et erreurs réelles.
5. **Scénarios de démonstration** : boutons normal/A/B/C exécutant le véritable pipeline.

Un compteur d'alertes compte une alerte par méthode et fenêtre ; plusieurs règles peuvent contribuer à une seule alerte baseline. Une même fenêtre peut donc compter pour deux alertes. Les exports CSV UTF-8 sont compatibles Excel et protègent les champs textuels contre leur interprétation comme formules. Dans l'interface HTML, chaque export est rattaché à l'identifiant de l'analyse affichée. Le serveur conserve les quatre dernières analyses en mémoire, sans base de données ; si une analyse a expiré ou si le serveur a été redémarré, relancer son calcul avant de l'exporter.

Le [déroulé de soutenance](docs/soutenance.md) propose sept minutes de démonstration et quinze questions techniques. Le choix des fenêtres dans l'onglet d'investigation permet aussi d'examiner une activité normale.

## Journal d’audit

Chaque analyse réussie des interfaces HTML et Streamlit et chaque nouveau calcul d’évaluation créent un fichier local `audit/<date UTC>_<identifiant>.json`. L’interface HTML affiche cet identifiant. Après redémarrage, retrouvez le fichier correspondant dans le dossier `audit`. Pour consulter la dernière entrée dans PowerShell, ouvrez le dossier du projet puis lancez

```powershell
Get-ChildItem .\audit\*.json | Sort-Object Name -Descending | Select-Object -First 1 | Get-Content -Raw -Encoding UTF8
```

Chaque entrée contient les volumes, les seuils des règles et les décisions par fenêtre, avec les règles déclenchées, le score et le seuil du modèle. Une évaluation ajoute ses métriques. Le SHA-256 du champ `window_id` encodé en UTF-8 permet de retrouver une fenêtre depuis un export. Les identités, adresses IP et noms des fichiers importés restent hors du journal. Les fichiers persistent jusqu’à leur suppression locale et Git les ignore. Les rapports du script en ligne de commande se trouvent dans `reports/`.

## Résultats expérimentaux

Les résultats vérifiés de cette livraison sont consignés dans [reports/resultats.md](reports/resultats.md). Ils proviennent exclusivement de l'exécution du pipeline. Les artefacts de référence sont :

- `reports/evaluation.json` : métriques, détection par scénario, paramètres, versions, périodes et empreintes des fichiers ;
- `reports/metrics.csv` et `confusion_matrices.json` : précision, rappel, F1, FPR et nombres TP/FP/TN/FN ;
- `reports/predictions.csv` : toutes les fenêtres et les deux décisions ;
- `reports/errors.csv` : faux positifs et faux négatifs avec contexte ;
- `reports/detection_delays.csv` : première alerte et scénarios manqués ;
- `output/pdf/rapport_cloudtrail_sentinel.pdf` : ancienne édition expérimentale produite par le script de rapport.

Le rapport expérimental décrit le protocole scientifique et l'interface Streamlit initiale, qui reste disponible. L'ajout de l'interface HTML conserve les données, les moteurs et les mesures de cette expérience.

Formules : `precision=TP/(TP+FP)`, `recall=TP/(TP+FN)`, `F1=2PR/(P+R)`, `FPR=FP/(FP+TN)`. Les matrices ont les lignes réelles `[normal,suspect]` et les colonnes prédites `[normal,suspect]`. Précision/rappel/F1 utilisent zéro si le dénominateur est nul ; le FPR reste non défini en l'absence de normaux.

Le délai est calculé par scénario : **fin de la première fenêtre signalée − début réel du scénario**. Il s'agit d'une estimation hors ligne sur fenêtres closes. Le délai de livraison CloudTrail, l'ingestion et le temps de calcul sont exclus. Un scénario manqué conserve un délai absent ; il ne devient jamais un délai nul. Le rappel par scénario et les métriques par fenêtre sont distingués dans les rapports.

## Tests et reproductibilité

La suite pytest vérifie JSON valide/invalide/vide, UTC, frontières des fenêtres, features, preuves des règles, ordre temporel R02, sérialisation joblib, inférence sur données nouvelles, calcul des métriques, scénarios manqués, absence de fuite de labels, partitions disjointes et reproductibilité du générateur. Les tests d'interface couvrent aussi les services HTTP HTML et les parcours Streamlit avec AppTest. Les vérifications réellement exécutées sont consignées dans `reports/validation.md` pour la livraison initiale et `reports/validation_html.md` pour l'interface HTML ; la simple présence d'un test ne prouve pas sa réussite.

Les dépendances directes sont épinglées dans `requirements.txt`. `requirements-lock.txt` conserve aussi les versions transitives testées sur Windows avec Python 3.11 (y compris les outils PDF facultatifs) ; pour reproduire cet environnement, l'utiliser à la place de `requirements.txt`. Le modèle garde un contrat de prétraitement et les versions d'entraînement. Le manifeste et les rapports gardent les empreintes des entrées. Pour une vérification sur une nouvelle machine, reconstruire les artefacts puis lancer la suite de tests. Les fichiers temporaires des tests sont dirigés vers `tmp/`, dans le projet. Les performances numériques ne constituent pas un objectif imposé aux tests.

## Limites

- Les données synthétiques et le faible nombre de scénarios ne permettent aucune conclusion sur des attaques réelles ; les résultats dépendent des choix du générateur.
- Les variantes subtiles peuvent partager exactement les caractéristiques des normaux : aucune méthode utilisant ces seules variables ne peut toujours distinguer l'intention.
- Le modèle est global, sans historique d'IP ni profil individuel. Un utilisateur habituellement peu actif n'est pas automatiquement comparé à sa propre activité passée.
- Les règles peuvent signaler de la maintenance autorisée ; Isolation Forest peut manquer une séquence proche de la distribution normale.
- Les fenêtres fixes coupent les séquences à leurs frontières et introduisent une latence ; des horaires UTC fixes et les sept compteurs simplifient la réalité.
- Les ARN de sessions assumées sont conservés distinctement ; la consolidation des sessions de rôles et les identités AWS sans ARN demanderaient une adaptation.
- Aucun contexte métier, inventaire de permissions, preuve d'utilisation de clé ou véritable géolocalisation IP n'est pris en compte.
- L'application est un analyseur local par lots, pas une plateforme de surveillance temps réel ni une protection AWS de production.

## Références primaires

- [AWS - Contenu d'un événement CloudTrail](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-record-contents.html)
- [AWS - Champ userIdentity](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-user-identity.html)
- [AWS - Journalisation IAM et STS avec CloudTrail](https://docs.aws.amazon.com/IAM/latest/UserGuide/cloudtrail-integration.html)
- [scikit-learn - IsolationForest](https://scikit-learn.org/1.6/modules/generated/sklearn.ensemble.IsolationForest.html)

Une fois les dépendances installées, le laboratoire fonctionne hors ligne.
