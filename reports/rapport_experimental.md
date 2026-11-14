# CloudTrail Sentinel

Rapport expérimental - EMSI, 5e année - Intelligence Artificielle pour la Cybersécurité


## 1. Détecter des comportements IAM inhabituels

*Projet académique de 5e année - Intelligence Artificielle pour la Cybersécurité - EMSI*

CloudTrail Sentinel analyse des événements AWS CloudTrail simulés afin de repérer des activités IAM qui méritent une investigation. IAM gouverne les identités et leurs permissions. Une modification de politique, une création de clé ou une succession de refus d'accès peuvent accompagner un abus de privilèges. Ces mêmes opérations peuvent aussi appartenir à une maintenance autorisée : leur présence seule ne suffit donc pas à conclure à une compromission.

### Problématique et hypothèse

La question expérimentale est la suivante : sur un laboratoire reproductible, dans quelle mesure un modèle d'anomalies complète-t-il une baseline de règles explicites ? Les règles traduisent quatre hypothèses de sécurité connues. Isolation Forest apprend la distribution de sept mesures comportementales normales, puis attribue un score aux nouvelles fenêtres. Les deux méthodes reçoivent exactement les mêmes événements et sont comparées sur la même unité d'analyse.

L'exécution étudiée traite 2 484 événements de test provenant de 12 identités, regroupés en 211 fenêtres de 15 minutes. La vérité terrain distingue 30 fenêtres suspectes et 181 fenêtres normales. Les chiffres du rapport proviennent des exports expérimentaux produits par le pipeline, puis sont insérés automatiquement lors de sa construction.

| Moteur | Précision | Rappel | F1 | FPR |
| --- | --- | --- | --- | --- |
| Règles | 85.7 % | 80.0 % | 82.8 % | 2.2 % |
| Isolation Forest | 96.0 % | 80.0 % | 87.3 % | 0.6 % |

### Périmètre et contribution

Le livrable associe un générateur déterministe, une validation structurée, un moteur de règles, un modèle sauvegardé, un protocole de comparaison et une interface d'investigation. Il fonctionne localement, sans compte AWS, service payant ou appel à un LLM. L'objectif pédagogique est de suivre le passage du journal brut à la décision et d'expliquer les erreurs observées, avec des événements justificatifs consultables.

Ces résultats décrivent une simulation contrôlée. Ils ne mesurent ni la diversité d'une organisation réelle ni la capacité à découvrir des attaques inconnues en production. Une alerte reste une hypothèse à examiner. La priorité est une chaîne simple, vérifiable et compréhensible, dont chaque résultat peut être relié à ses données d'entrée.


## 2. Contexte, architecture et flux

*Du journal AWS à une décision consultable et traçable*

AWS CloudTrail journalise des actions réalisées sur un compte AWS, notamment les appels API de gestion. Les champs eventTime, eventName, eventSource et userIdentity permettent de reconstruire qui a demandé quelle opération et quand. sourceIPAddress, requestParameters et errorCode apportent du contexte. Une entrée décrit une demande et éventuellement son échec ; elle ne garantit pas qu'une modification sensible a réussi.

Le laboratoire cible uniquement iam.amazonaws.com. Les événements d'autres services peuvent être structurellement valides, mais sont exclus de l'analyse IAM avec un comptage explicite. L'identité d'agrégation est l'ARN observé ; en son absence, un couple compte et principalId doit permettre une identification non ambiguë. Pour les rôles assumés, l'ARN peut représenter une session : la portée de l'identité doit donc être expliquée lors de toute extension à des journaux réels.

| Étape | Responsabilité et sortie |
| --- | --- |
| Validation | JSON Records ou tableau ; champs vérifiés avec Pydantic, dates conscientes du fuseau, eventID uniques. |
| Prétraitement | Filtrage IAM, conversion UTC, tri et indicateurs d'action sensible, privilège et horaires. |
| Agrégation | Une ligne par identité et fenêtre fixe de 15 minutes ; sept caractéristiques numériques. |
| Détection | Règles avec preuves et score Isolation Forest avec seuil normal de validation. |
| Exploitation | Streamlit affiche chronologie, alertes, événements, comparaison et exports CSV. |

### Une logique partagée

L'interface et les scripts appellent le même pipeline. Les pages de démonstration chargent de véritables fichiers JSON et recalculent les prédictions ; aucun verdict d'écran n'est préenregistré. Les résultats de chaque fenêtre conservent la liste des eventID, ce qui relie le score, les règles déclenchées et les journaux présentés à l'analyste. La vérité terrain est lue uniquement par le protocole d'évaluation.

Python 3.11, pandas, NumPy, Pydantic, scikit-learn, joblib et Streamlit constituent une architecture proportionnée à un PC étudiant. Une base de données et une infrastructure distribuée n'apporteraient pas de bénéfice au volume de ce laboratoire. La configuration centralise les fenêtres, horaires, seuils de règles et paramètres d'apprentissage ; les chemins sont résolus depuis la racine du projet.

La séparation entre importation, calcul, détection et présentation facilite les vérifications. Une erreur de structure provoque un rejet explicite du fichier au lieu de supprimer silencieusement certains événements, car une suppression non signalée pourrait modifier les scores et fausser les dénominateurs des métriques.


## 3. Dataset et protocole expérimental

*Variabilité normale, scénarios suspects et séparation temporelle*

Le générateur utilise une graine fixe (42) pour reproduire les séquences, horaires, adresses fictives et identifiants d'événement. Les identités persistent entre sessions. Les événements reprennent les principaux champs CloudTrail ; les adresses de documentation et le compte fictif évitent de dépendre d'une infrastructure externe. Les labels et scénarios sont conservés dans des fichiers sidecars séparés des journaux.

| Partition | Événements | Sessions | Période UTC |
| --- | --- | --- | --- |
| train | 4 809 | 529 | 2026-01-05 au 2026-01-18 |
| validation | 1 604 | 179 | 2026-02-02 au 2026-02-06 |
| test | 2 484 | 211 | 2026-03-02 au 2026-03-06 |

L'entraînement contient uniquement des comportements normaux. La validation normale est ultérieure et sert à calibrer le seuil. Le test est encore postérieur ; il n'est chargé ni pour apprendre les arbres ni pour choisir le seuil. Un scénario généré reste dans sa partition. Les contrôles du script de comparaison vérifient la provenance, les empreintes et la séparation chronologique des fichiers afin de rendre ce protocole auditable.

### Trois familles suspectes

A simule des modifications inhabituelles de privilèges : AttachUserPolicy, PutUserPolicy et AttachRolePolicy. B simule une création de clé suivie d'appels IAM rapprochés, parfois avec plusieurs IP. C simule un volume élevé d'opérations variées, avec des refus d'accès et une activité hors horaires. Ces familles explorent respectivement permissions, identifiants et fréquence, trois dimensions différentes d'un comportement IAM.

| Scénario test | Nombre | Intérêt expérimental |
| --- | --- | --- |
| A / B / C | 10 / 10 / 10 | Répétitions d'intensité variable, dont des cas subtils. |
| Administration autorisée | 13 | Mesurer les alertes sur de vrais changements légitimes simulés. |
| Pic normal / rotation IP | 9 / 6 | Tester la confusion entre variation normale et anomalie. |

Les exemples normaux incluent des consultations, des changements autorisés, des pics de lecture et des rotations d'IP. Ils sont présents dès l'entraînement pour éviter une normalité artificiellement uniforme. Les intensités suspectes varient : certaines séquences peuvent rester sous les seuils ou ressembler à la population normale. Leur éventuelle non-détection est conservée dans les résultats, ce qui permet de discuter les limites plutôt que de sélectionner seulement des cas faciles.

*Un label est une vérité terrain de simulation : il décrit l'intention du générateur, pas une preuve issue d'une enquête réelle.*


## 4. Prétraitement et caractéristiques

*Sept mesures numériques, aucun identifiant ou label dans le modèle*

Après validation, les événements sont convertis en UTC et triés chronologiquement. Ils sont regroupés par identité dans des fenêtres fixes semi-ouvertes de 15 minutes : un événement placé exactement à la borne de fin appartient à la fenêtre suivante. Aucune fenêtre vide n'est créée. Cette unité commune évite de comparer un moteur par événement et l'autre par session, ce qui produirait des métriques incompatibles.

| Caractéristique | Définition et justification |
| --- | --- |
| event_count | Nombre total d'appels IAM ; renseigne sur l'intensité d'activité. |
| unique_actions | Nombre d'actions distinctes ; donne une mesure simple de diversité. |
| failed_requests | Appels avec errorCode ; distingue l'activité réussie des tentatives en échec. |
| sensitive_actions | Actions appartenant à une liste explicite d'opérations sensibles. |
| unique_source_ips | Nombre d'IP distinctes observées dans la fenêtre ; aucune réputation IP. |
| off_hours_events | Appels hors 08 h - 19 h UTC ; horaires conventionnels du laboratoire. |
| privilege_changes | Tentatives d'opérations modifiant des permissions ; inclut les demandes échouées. |

L'entrée numérique est sélectionnée par une liste blanche de sept colonnes. eventID, ARN, IP brute, nom du scénario et label sont exclus. Les identifiants servent à regrouper et retrouver les événements, sans devenir des dimensions apprises. Les labels restent dans un autre fichier. Cette séparation réduit une fuite directe de vérité terrain qui rendrait l'évaluation artificiellement favorable.

Le modèle est un modèle global de la population normale. Il ne construit pas un historique individuel pour chaque utilisateur : l'identité est la clé d'agrégation, puis elle est retirée des variables numériques. Une fenêtre atypique pour un utilisateur donné peut donc sembler ordinaire dans la population ; inversement, un administrateur rare peut être signalé. Cette limite doit être distinguée d'une modélisation personnalisée des habitudes IAM.

### Cohérence entraînement / prédiction

Le contrat de prétraitement sauvegardé décrit les colonnes, les horaires, les actions sensibles et la taille de fenêtre. Une modification de ce contrat demande un réentraînement. Les valeurs doivent être numériques, finies et positives ou nulles. Isolation Forest applique des partitions par variable ; une standardisation n'est pas nécessaire ici, car les dimensions sont des comptes dont les ordres de grandeur restent interprétables.

*Expliquer un score consiste ici à montrer les mesures réellement observées et leur contexte normal. Aucune attribution causale d'une variable à la décision n'est calculée.*


## 5. Baseline : quatre règles explicites

*Des conditions déterministes, des seuils lisibles et des preuves*

La baseline fournit un point de comparaison compréhensible. Chaque règle traduit une hypothèse précise et produit un identifiant, un nom, une description, une condition, une sévérité et la liste des événements justificatifs. Une fenêtre est suspecte pour cette méthode dès qu'au moins une règle se déclenche. Les règles ne lisent jamais les annotations du générateur.

| Règle | Condition dans la même fenêtre | Sévérité |
| --- | --- | --- |
| R01 - privilèges | Au moins 3 tentatives de modifications de permissions. | Élevée |
| R02 - clé puis activité | CreateAccessKey réussi, suivi d'au moins 15 appels IAM strictement postérieurs. | Élevée |
| R03 - refus répétés | Au moins 5 réponses AccessDenied ou AccessDeniedException. | Moyenne |
| R04 - IP et sensibilité | Au moins 2 IP distinctes et une action sensible. | Moyenne |

### Pourquoi ces choix ?

R01 couvre des changements de permissions groupés, même si les tentatives échouent. R02 ajoute un ordre temporel : les lectures placées avant une création de clé ne satisfont pas la condition. Une création refusée ne prouve pas qu'un identifiant utilisable a été obtenu. R03 matérialise une répétition de refus, compatible avec une exploration ou une mauvaise configuration. R04 associe deux observations ; une seule IP externe ne déclenche pas cette règle.

R04 mesure une diversité d'IP à l'intérieur de la fenêtre. Elle ne détermine pas qu'une adresse serait historiquement inconnue ou malveillante. De même, R02 observe l'activité de l'identité après la création ; les seules caractéristiques retenues ne démontrent pas que la nouvelle clé a causé les appels suivants. Cette prudence évite de transformer une corrélation temporelle en conclusion d'enquête.

Les seuils sont configurables et doivent être défendus comme des hypothèses de laboratoire. Un administrateur autorisé peut dépasser R01 pendant un déploiement ; une rotation réseau peut déclencher R04. Les faux positifs sont attendus et quantifiés. Réduire un seuil augmente généralement la sensibilité au prix d'un volume d'alertes supérieur, mais l'effet exact dépend des données observées.

### Portée et limites

Les conditions sont évaluées sur des fenêtres fixes et indépendantes. Une création de clé à la fin d'une fenêtre, suivie d'un pic dans la suivante, peut échapper à R02. Les règles couvrent des motifs connus et ne cherchent pas toute combinaison rare. Leur avantage est la traçabilité : un analyste peut relire les événements qui satisfont la condition et vérifier si une opération de maintenance l'explique.


## 6. Isolation Forest : apprendre la normalité

*Un score statistique global et un seuil normal de validation*

Isolation Forest construit un ensemble d'arbres de partitionnement aléatoire. À chaque branche, une variable et une valeur de coupure sont choisies pour diviser les observations. Une observation rare tend à être isolée après peu de divisions. Les longueurs de chemin moyennes fournissent donc une mesure de caractère atypique. L'algorithme convient à un tableau de comptes comportementaux et reste léger pour la taille du laboratoire.

| Paramètre | Valeur de cette exécution | Rôle |
| --- | --- | --- |
| n_estimators | 200 | Nombre d'arbres ; stabilise l'estimation moyenne. |
| max_samples | 256 | Sous-échantillon maximal par arbre ; maîtrise le coût. |
| contamination | auto | Conserve l'offset standard ; la décision finale est recalibrée séparément. |
| random_state | 42 | Fixe l'aléatoire pour reproduire l'apprentissage. |
| Fenêtres train / validation | 529 / 179 | Apprentissage normal puis calibration normale indépendante. |

Le système utilise le score anomaly_score = -score_samples de scikit-learn. Plus il est élevé, plus la fenêtre est statistiquement atypique pour la forêt apprise. Il n'est pas une probabilité de cyberattaque et ne justifie pas un pourcentage de compromission. Le verdict final n'utilise pas directement predict : il compare ce score à un seuil explicite, propre au protocole de validation.

Le seuil est le quantile supérieur des scores normaux de validation correspondant à un budget cible de 2.0 % de faux positifs. La règle finale est strictement score > seuil. La valeur obtenue est 0.668156 ; le taux effectivement observé sur la validation est 1.7 %. Les égalités au seuil sont normales. Un petit jeu de validation ou des scores identiques peuvent empêcher d'atteindre exactement le taux cible.

### Entraînement, inférence et interprétation

Les arbres sont appris uniquement à partir des fenêtres normales de train. La validation fixe ensuite le seuil sans consulter les anomalies du test. À l'inférence, les mêmes sept variables sont calculées et le modèle sauvegardé attribue un score. Les labels du laboratoire servent seulement à contrôler les partitions et mesurer les résultats ; ils ne sont pas des variables d'entrée. La méthode est donc une détection d'anomalies non supervisée avec calibration normale.

Pour comprendre une alerte, l'interface montre les comptes observés et des références descriptives issues du train. Ces informations contextualisent la décision sans démontrer qu'une seule variable l'a causée. Une analyse de causalité ou une méthode d'attribution spécialisée constituerait un travail supplémentaire ; les observations du dashboard restent des éléments d'investigation.


## 7. Évaluation commune et résultats

*Même test, mêmes fenêtres, deux décisions indépendantes*

La vérité terrain d'une fenêtre est l'union de ses labels d'événements : la présence d'au moins un événement suspect rend la fenêtre suspecte. Les deux méthodes produisent chacune une décision binaire sur ce même ensemble. TP désigne une fenêtre suspecte détectée ; FN une fenêtre suspecte manquée ; FP une fenêtre normale signalée ; TN une fenêtre normale correctement laissée sans alerte.

La précision vaut TP / (TP + FP) et mesure la part d'alertes correspondant aux scénarios suspects. Le rappel vaut TP / (TP + FN) et mesure la part des fenêtres suspectes retrouvées. F1 est leur moyenne harmonique. Le taux de faux positifs vaut FP / (FP + TN). Il se distingue de la part de fausses alertes : son dénominateur est l'ensemble des fenêtres normales. Sans fenêtres normales, la FPR est non définie.

| Méthode | Précision | Rappel | F1 | FPR |
| --- | --- | --- | --- | --- |
| Règles | 85.7 % | 80.0 % | 82.8 % | 2.2 % |
| Isolation Forest | 96.0 % | 80.0 % | 87.3 % | 0.6 % |

### Matrices de confusion

Règles : matrice [TN, FP ; FN, TP] = [177, 4 ; 6, 24].

Isolation Forest : matrice [TN, FP ; FN, TP] = [180, 1 ; 6, 24].

Les graphiques sont construits avec les valeurs calculées, sans résultats saisis manuellement. Une F1 supérieure sur ce test signifie un meilleur compromis pour cette distribution synthétique. Le coût opérationnel d'une alerte ou d'un scénario manqué n'est pas modélisé par F1 ; ces coûts pourraient conduire à choisir un autre seuil dans une organisation réelle.

*Les règles de décision sont figées avant le test. Les résultats de test ne servent pas à recalibrer automatiquement le modèle.*


## 8. Scénarios, erreurs et délai

*Comprendre ce qui est détecté et ce qui échappe aux moteurs*

Le rappel par famille ci-dessous utilise les scénarios générés comme unité : un scénario est détecté si au moins une de ses fenêtres est signalée. Cette mesure complète les métriques par fenêtre et ne les remplace pas. Les délais moyens sont calculés uniquement sur les scénarios effectivement détectés ; les scénarios manqués conservent une valeur absente.

| Méthode | Famille | Détectés / total | Rappel | Délai moyen |
| --- | --- | --- | --- | --- |
| Isolation Forest | A | 8 / 10 | 80.0 % | 13.8 min |
| Isolation Forest | B | 8 / 10 | 80.0 % | 14.2 min |
| Isolation Forest | C | 8 / 10 | 80.0 % | 13.8 min |
| Règles | A | 8 / 10 | 80.0 % | 13.8 min |
| Règles | B | 8 / 10 | 80.0 % | 14.2 min |
| Règles | C | 8 / 10 | 80.0 % | 13.8 min |

Le délai est la différence entre le début réel du scénario et la fin de sa première fenêtre signalée. Il suppose que les fenêtres de 15 minutes sont closes avant la décision. Il inclut donc l'attente de fermeture, mais exclut les délais de livraison CloudTrail, d'ingestion et de calcul. Une simulation hors ligne de ce délai ne démontre pas une capacité de détection temps réel.

### Exemples issus de l'export des erreurs

| Méthode | Erreur | Scénario | Observations réelles |
| --- | --- | --- | --- |
| Règles | FP | authorized_admin | 9 appels ; 3 privilèges ; 0 échecs |
| Règles | FN | A | 8 appels ; 2 privilèges ; 0 échecs |
| Isolation Forest | FP | authorized_admin | 13 appels ; 4 privilèges ; 2 échecs |
| Isolation Forest | FN | A | 8 appels ; 2 privilèges ; 0 échecs |

Un faux positif doit être rapproché du scénario normal annoté et des événements justificatifs : une maintenance peut partager les compteurs d'une activité suspecte. Un faux négatif indique qu'un scénario ne satisfait pas les conditions retenues, ou que ses variables se situent dans une zone que la forêt juge normale. Les exemples affichés décrivent des observations ; ils ne prouvent pas à eux seuls la cause interne d'une prédiction ML.

Les exports complets conservent toutes les erreurs et les eventID associés. Cette traçabilité permet de revoir une décision, de formuler une amélioration et de la tester ensuite sur de nouvelles données. Ajuster les seuils après lecture de ces erreurs imposerait un nouveau test indépendant pour annoncer une nouvelle performance sans optimisme expérimental.


## 9. Reproductibilité et démonstration

*Une chaîne locale, des artefacts identifiés et une investigation guidée*

La reproduction commence par un environnement virtuel Python 3.11 et l'installation des versions fixées dans requirements.txt. Le générateur écrit les trois partitions et les démonstrations ; le script d'entraînement sauvegarde la forêt et ses métadonnées ; le script d'évaluation exporte les mesures. Streamlit charge ensuite ces artefacts locaux. Les dépendances de génération du présent PDF sont séparées dans requirements-docs.txt.

| Commande depuis la racine | Résultat attendu |
| --- | --- |
| python -m scripts.generate_data | JSON et sidecars reproductibles ; manifeste avec empreintes. |
| python -m scripts.train_model | Modèle joblib, contrat, paramètres, seuil et provenance. |
| python -m scripts.evaluate | CSV des prédictions, erreurs, métriques et délais ; synthèse JSON. |
| python -m pytest | Exécution des vérifications ; le journal de commande indique les succès et échecs réels. |
| python -m streamlit run app.py | Application locale : analyse, investigation, évaluation et scénarios. |

### Provenance de l'exécution documentée

La version Python utilisée pour l'évaluation est 3.11.15 et la version scikit-learn est 1.6.1. Les métadonnées conservent le contrat de prétraitement et les périodes d'apprentissage. Les empreintes SHA-256 permettent de vérifier qu'une comparaison porte sur les mêmes fichiers ; elles garantissent l'identité des artefacts, pas la pertinence du protocole.

*SHA-256 du test : cc9406b79020a1f72b593331be78cedcc653f489e3cd3dfb156551181f6a4cac*

*SHA-256 du modèle : a5e42bde8e0a4be9f192f1724e97407d9cda482ce36af549e3376ad8769447ea*

### Démonstration de sept minutes

Le premier temps présente le risque IAM et le flux de données. L'activité normale permet ensuite de montrer les compteurs et le verdict réellement calculé. Une séquence suspecte est chargée depuis la page des scénarios, puis une alerte est ouverte pour relier score, règles et événements. La fin compare précision, rappel, faux positifs et limites. Les boutons exécutent réellement le pipeline ; une non-détection éventuelle reste visible et peut être commentée.

Les vérifications couvrent le parsing, les entrées mal formées ou vides, les frontières temporelles, les caractéristiques, les règles, le chargement du modèle, les prédictions, les métriques et la séparation des labels. Le journal d'exécution des tests fournit leur statut réel. La validation de l'interface complète ces contrôles en vérifiant que les pages consomment les mêmes résultats que les scripts.


## 10. Limites, perspectives et références

*Ce que l'expérience permet de défendre devant le jury*

La limite principale est la distribution synthétique. Le générateur et les détecteurs sont conçus autour de dimensions communes : volume, erreurs, sensibilité, IP et horaires. La présence de normaux difficiles et de scénarios subtils rend la comparaison plus informative, mais n'élimine pas ce biais. Les métriques obtenues ne prédisent pas directement les performances sur des journaux AWS réels, où les services, rôles, organisations et usages varient davantage.

Les règles ignorent les séquences qui franchissent une frontière de fenêtre. Le modèle global ne personnalise pas les habitudes d'un utilisateur et ne représente ni les relations entre identités et ressources ni le contenu sémantique d'une politique IAM. Les horaires UTC sont une convention fixe. Une compromission discrète peut conserver des compteurs ordinaires ; une intervention légitime inhabituelle peut produire un score élevé. Ces deux situations expliquent pourquoi l'investigation humaine reste nécessaire.

### Améliorations mesurables

Une suite raisonnable consisterait à évaluer le pipeline sur des journaux réels anonymisés et autorisés, puis à séparer les usages par rôle métier. Des fenêtres glissantes ou un état séquentiel pourraient relier des actions éloignées d'une frontière. Il faudrait aussi suivre la dérive de la distribution normale, documenter les changements de seuil et garder un jeu d'évaluation indépendant. Chaque amélioration devrait être comparée à la baseline avec les mêmes unités et des coûts d'alerte explicites.

### Conclusion expérimentale

CloudTrail Sentinel fournit une chaîne complète et reproductible de détection IAM. La baseline exprime des motifs connus avec des preuves simples ; Isolation Forest apporte un jugement statistique sur la population normale. Leurs différences et leurs erreurs sont calculées sur un test séparé. La contribution du projet est autant la traçabilité de cette comparaison que son score final : l'analyste peut revenir du verdict aux observations et reconnaître la portée limitée d'une alerte.

### Bibliographie primaire

1. [AWS - Contenu des enregistrements CloudTrail](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-record-contents.html)

2. [AWS - Élément userIdentity](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-user-identity.html)

3. [scikit-learn 1.6 - IsolationForest](https://scikit-learn.org/1.6/modules/generated/sklearn.ensemble.IsolationForest.html)

4. [scikit-learn 1.6 - Évaluation des modèles](https://scikit-learn.org/1.6/modules/model_evaluation.html)

*Documentation de référence consultée pour le format AWS et l'interprétation du modèle. Les mesures numériques proviennent exclusivement des artefacts locaux de l'expérience.*
