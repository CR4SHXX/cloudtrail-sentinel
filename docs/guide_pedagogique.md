# Comprendre et défendre CloudTrail Sentinel

Ce guide explique la logique du projet, sans demander de mémoriser le code. Les
exemples numériques de caractéristiques ci-dessous sont des exemples de calcul ;
les performances expérimentales doivent être lues dans les rapports générés.

## 1. Architecture : un pipeline partagé

**À quoi sert ce composant ?** Il transforme des journaux en hypothèses
d'investigation, puis rend les résultats consultables. Un seul pipeline est
appelé par l'interface et les scripts : les deux utilisent les mêmes fonctions.

**Comment fonctionne-t-il ?** Un fichier JSON entre dans le chargeur. Le
prétraitement conserve les appels IAM, puis l'agrégation produit une ligne par
identité et fenêtre. Les règles et Isolation Forest analysent ces mêmes
fenêtres. Les labels, chargés séparément pour l'évaluation, n'interviennent pas
dans cette chaîne de prédiction.

**Exemple d'entrée/sortie.** Plusieurs événements `GetUser`, `PutUserPolicy` et
`ListRoles` d'une identité deviennent une fenêtre contenant des compteurs, un
score ML, deux verdicts et les eventID permettant de retrouver les événements.

**Pourquoi cette organisation ?** Elle évite de reproduire le calcul dans le
dashboard. Elle reste lisible et testable sur un PC étudiant, sans serveur AWS
ni base de données.

**Réponse au jury.** « Le dashboard est une vue sur un pipeline Python commun.
La détection est réellement calculée à partir des événements importés. »

## 2. Génération des données et vérité terrain

**À quoi sert ce composant ?** Il crée un laboratoire reproductible sans compte
AWS et fournit une vérité terrain connue pour mesurer les erreurs.

**Comment fonctionne-t-il ?** Le générateur utilise une graine fixe et douze
identités persistantes. Il produit des lectures IAM, des modifications
administratives légitimes, des rotations d'IP et des pics de lecture. Trois
familles suspectes sont ajoutées au test : modifications de privilèges (A),
création de clé suivie d'appels rapprochés (B), multiplication d'appels et
d'erreurs (C). Chaque épisode reste dans sa partition et dans une fenêtre de
quinze minutes. Deux répétitions de faible intensité par famille rendent la
séparation moins facile.

**Exemple d'entrée/sortie.** `python scripts/generate_data.py --seed 42` écrit
`data/train.json`, `validation.json`, `test.json`, leurs sidecars de labels et
les démonstrations. Un événement contient un `eventTime`, un `eventName`, un
`userIdentity` et un `eventID`. Son label se trouve uniquement dans le fichier
`*.labels.json`, à la clé de cet eventID.

**Pourquoi ce choix ?** Des données synthétiques autorisent des séquences
contrôlées et vérifiables. Les trois scénarios couvrent les permissions, les
identifiants et la fréquence d'activité, trois dimensions différentes d'un abus
IAM. Leurs caractéristiques peuvent aussi apparaître dans des activités
légitimes : les normaux difficiles sont donc nécessaires.

**Réponse au jury.** « Nous connaissons l'intention simulée de chaque épisode.
Cette vérité terrain sert à l'évaluation ; elle n'entre pas dans les features.
Le test synthétique ne démontre pas une efficacité en production. »

## 3. Chargement et validation JSON

**À quoi sert ce composant ?** Il empêche d'analyser silencieusement des données
incomplètes, ambiguës ou mal formées.

**Comment fonctionne-t-il ?** Pydantic vérifie les champs nécessaires, les types,
les horodatages avec fuseau et une identité exploitable. Le chargeur accepte une
enveloppe `{"Records": [...]}` ou un tableau d'événements. Un événement invalide
fait rejeter le document entier avec un message de localisation. Les eventID
dupliqués sont refusés pour éviter un double comptage. Un tableau vide est un
jeu valide sans événement ; un fichier vide n'est pas un document JSON valide.

**Exemple d'entrée/sortie.** `eventTime="2026-03-02T10:01:00+01:00"` devient un
datetime UTC à `09:01`. Un horodatage sans fuseau produit une erreur explicite.

**Pourquoi Pydantic ?** Il exprime le contrat de données avec des types et des
validateurs lisibles. Un simple `json.loads` vérifierait seulement la syntaxe.

**Réponse au jury.** « Un JSON syntaxiquement correct n'est pas forcément un
événement CloudTrail exploitable. Nous validons aussi les champs métier. »

## 4. Prétraitement et identité

**À quoi sert ce composant ?** Il construit une chronologie comparable et les
indicateurs nécessaires au calcul des compteurs.

**Comment fonctionne-t-il ?** Le module conserve `iam.amazonaws.com`, convertit
les dates en UTC et trie les événements. L'ARN exact désigne l'identité. En son
absence, le couple `accountId:principalId` sert d'identifiant. Les listes
d'actions sensibles et de modifications de privilèges sont centralisées.
L'activité hors horaires correspond à l'extérieur de `[08:00, 19:00[` UTC par
défaut. Les week-ends n'ont pas de traitement particulier.

**Exemple d'entrée/sortie.** Un événement `AttachUserPolicy` normalisé porte
`is_sensitive=True` et `is_privilege=True`. Une tentative échouée conserve ces
indicateurs : une tentative de modification peut mériter une investigation.

**Pourquoi pandas et UTC ?** pandas facilite le tri et le regroupement. UTC
évite les ambiguïtés entre machines et les changements d'heure. Ces horaires
sont une convention du laboratoire, à adapter au contexte opérationnel.

**Réponse au jury.** « Nous normalisons la chronologie et l'identité avant tout
calcul. Les sessions de rôle restent des identités distinctes si leurs ARN
diffèrent ; nous n'inférons pas un regroupement entre sessions. »

## 5. Agrégation et construction des features

**À quoi sert ce composant ?** Un appel isolé donne peu de contexte. Les
compteurs d'une fenêtre décrivent une courte séquence comportementale.

**Comment fonctionne-t-il ?** Les événements sont regroupés par identité et
fenêtre fixe de quinze minutes, configurable. Une fenêtre est semi-ouverte :
`[09:00, 09:15[`. Un événement à `09:15:00` entre dans la fenêtre suivante.
Les fenêtres sans événement ne sont pas créées.

| Feature | Calcul | Ce qu'elle décrit |
|---|---|---|
| `event_count` | Nombre d'événements | Volume |
| `unique_actions` | Nombre d'actions distinctes | Diversité des API |
| `failed_requests` | Nombre d'événements avec errorCode | Échecs, tous codes confondus |
| `sensitive_actions` | Nombre d'actions de la liste sensible | Activité à impact potentiel |
| `unique_source_ips` | Nombre d'IP distinctes | Diversité réseau dans la fenêtre |
| `off_hours_events` | Nombre d'événements hors horaires | Contexte temporel |
| `privilege_changes` | Nombre de tentatives de modification de permissions | Activité de privilèges |

**Exemple d'entrée/sortie.** Dans une même fenêtre diurne, six appels distincts
sont `GetUser`, `AttachUserPolicy`, `PutUserPolicy`, `ListRoles`,
`AttachRolePolicy`, `ListUsers`. Deux IP sont présentes et seul `PutUserPolicy`
échoue. Le vecteur, dans l'ordre du tableau, vaut `[6, 6, 1, 3, 2, 0, 3]`.

**Pourquoi ces features ?** Ce sont des nombres simples à expliquer et à
recalculer. Les noms d'utilisateur, eventID, IP brutes et labels ne sont pas des
variables du modèle. Les arbres d'Isolation Forest n'exigent pas une
standardisation de ces compteurs pour fonctionner.

**Réponse au jury.** « Nous comparons des fenêtres avec sept compteurs
interprétables. Le modèle est global : il ne mémorise pas un profil historique
personnel par utilisateur et ne sait pas si une IP est historiquement nouvelle. »

## 6. Baseline : quatre règles explicites

**À quoi sert ce composant ?** Il détecte des motifs définis à l'avance et donne
une référence compréhensible pour comparer le ML.

**Comment fonctionne-t-il ?** Une fenêtre est signalée si au moins une règle
déclenche. Chaque déclenchement conserve un identifiant, une description, une
condition, une sévérité et les eventID justificatifs. Les seuils sont dans la
configuration.

| Règle | Condition par défaut |
|---|---|
| R01 | Au moins trois tentatives de modification des privilèges |
| R02 | Une création de clé réussie, puis au moins quinze appels IAM strictement postérieurs dans la même fenêtre |
| R03 | Au moins cinq erreurs `AccessDenied` ou `AccessDeniedException` |
| R04 | Au moins une action sensible et au moins deux IP dans la même fenêtre |

**Exemple d'entrée/sortie.** Le vecteur de la section précédente et ses
événements déclenchent R01 et R04. La réponse contient les vraies références
d'événements. R02 ne se contente pas d'un nombre total d'appels : elle vérifie
l'ordre des timestamps après la création réussie de la clé.

**Pourquoi des règles Python ?** Elles sont déterministes, rapides et faciles à
auditer. Elles représentent une expertise explicite, contrairement au modèle
qui apprend une distribution.

**Réponse au jury.** « Une règle explique exactement sa condition. R04 décrit
une coexistence de plusieurs IP dans une fenêtre, sans affirmer un changement
par rapport à l'historique. R02 ne relie pas deux fenêtres successives et ne
prouve pas que la clé créée a effectivement servi aux appels suivants. »

## 7. Isolation Forest : entraînement et calibration

**À quoi sert ce composant ?** Il recherche des combinaisons de compteurs rares
par rapport aux comportements normaux d'entraînement, sans écrire une règle
pour chaque combinaison.

**Comment fonctionne-t-il ?** Isolation Forest construit des arbres en tirant
au hasard une feature et une coupure. Un point isolé en peu de coupures est
considéré comme plus atypique. Le modèle apprend sur les seules fenêtres
normales de janvier. Un jeu normal de février, indépendant, sert à calibrer le
seuil. Le test de mars reste réservé à l'évaluation.

Le projet calcule `anomaly_score = -model.score_samples(features)`. Un score
plus élevé signifie plus atypique. Le seuil est le quantile supérieur à 98 %
des scores de validation normale, avec la méthode `higher`. La décision est
strictement `score > seuil`. Le budget cible est donc 2 % de faux positifs sur
la validation ; ce n'est pas une garantie de 2 % sur de nouvelles données.

| Paramètre | Valeur par défaut | Rôle |
|---|---|---|
| `n_estimators` | 200 | Nombre d'arbres ; stabilité contre coût de calcul |
| `max_samples` | 256 au maximum | Fenêtres tirées pour construire chaque arbre |
| `contamination` | `auto` | Décalage interne scikit-learn ; nous utilisons ensuite notre propre seuil |
| `random_state` | 42 | Reproductibilité des tirages |

**Exemple d'entrée/sortie.** Deux matrices numériques, train et validation,
produisent un modèle entraîné, un seuil et des métadonnées. Aucun tableau de
labels n'est fourni à `fit`. Le fichier de métadonnées enregistre aussi les
horaires, la durée des fenêtres, la liste des features et la version de
scikit-learn.

**Pourquoi cet algorithme ?** Il convient aux données tabulaires, fonctionne
sans classes d'attaque d'entraînement et reste peu coûteux. Un réseau neuronal
serait plus lourd à justifier ici. Un classifieur supervisé exigerait des labels
d'entraînement et risquerait d'apprendre les particularités des seuls scénarios
synthétiques.

**Réponse au jury.** « L'apprentissage est non supervisé au sens où le modèle
n'apprend pas des classes de scénarios. Nous construisons néanmoins un jeu
normal connu pour l'entraînement et la calibration. Les labels du test servent
uniquement à mesurer les erreurs. »

## 8. Inférence, sauvegarde et contexte explicatif

**À quoi sert ce composant ?** Il applique le modèle enregistré à de nouveaux
événements et relie chaque score à des observations vérifiables.

**Comment fonctionne-t-il ?** Le pipeline reproduit exactement validation,
prétraitement et agrégation. La matrice est extraite par une liste blanche de
sept colonnes. Le modèle calcule les scores et les compare au seuil sauvegardé.
Un changement de fenêtre, d'horaires ou de définition des features impose un
réentraînement. joblib conserve l'estimateur et ses paramètres ; seuls les
modèles locaux de confiance sont chargés.

**Exemple d'entrée/sortie.** `data/demo_c.json` produit une fenêtre avec soixante
appels et dix-huit erreurs simulées, puis un score et un verdict calculés. Le
dashboard montre les compteurs et les événements associés, même si le verdict
diffère de l'attente de démonstration.

**Pourquoi joblib et des observations simples ?** joblib est adapté à la
persistance d'estimateurs scikit-learn. Les compteurs observés permettent une
investigation claire sans ajouter une bibliothèque d'explication complexe.

**Réponse au jury.** « Le score est un indice d'anomalie, jamais une probabilité
de cyberattaque. Les compteurs affichés décrivent le contexte ; ils ne prouvent
pas qu'une feature a causé à elle seule la prédiction. »

## 9. Évaluation des deux méthodes

**À quoi sert ce composant ?** Il mesure ce que détecte chaque méthode, ce
qu'elle manque et le coût des alertes injustifiées.

**Comment fonctionne-t-il ?** Les deux moteurs sont évalués sur les mêmes
fenêtres de test. Une fenêtre est réellement suspecte si au moins un de ses
événements porte un label suspect dans le sidecar. Pour chaque moteur, la
matrice de confusion compte : TP (suspect détecté), FP (normal signalé), TN
(normal non signalé), FN (suspect manqué).

| Mesure | Formule | Question |
|---|---|---|
| Précision | `TP / (TP + FP)` | Parmi les alertes, combien correspondent aux suspects étiquetés ? |
| Rappel | `TP / (TP + FN)` | Parmi les suspects étiquetés, combien sont détectés ? |
| F1 | `2 × précision × rappel / (précision + rappel)` | Quel compromis entre les deux ? |
| FPR | `FP / (FP + TN)` | Quelle fraction des fenêtres normales est signalée ? |

Quand le dénominateur ne permet pas une mesure, le rapport doit en montrer la
convention plutôt que prétendre disposer d'une observation. Un bon rappel peut
coexister avec trop de faux positifs. L'accuracy seule serait trompeuse si les
normaux dominaient fortement.

**Délai.** L'alerte d'une fenêtre est disponible à sa fermeture simulée. Le
délai d'un scénario détecté est `fin de première fenêtre alertée - début du
scénario`. Les scénarios manqués ne reçoivent pas un délai nul et sont comptés
séparément. Ce délai hors ligne n'inclut ni livraison CloudTrail ni latence de
calcul ; l'import manuel de fichiers ne constitue pas un système temps réel.

**Exemple d'entrée/sortie.** Des verdicts calculés et `test.labels.json`
produisent le tableau comparatif, les matrices, les délais et la liste des
erreurs. Consulter `reports/` après l'exécution des scripts : aucun chiffre de
performance n'est fixé dans ce guide.

**Pourquoi un test distinct ?** Ajuster le seuil en regardant les résultats du
test rendrait la mesure optimiste. Des dates et des épisodes distincts évitent
de répartir artificiellement la même séquence entre apprentissage et test.

**Réponse au jury.** « La comparaison porte sur la même unité : une identité
pendant quinze minutes. Nous présentons aussi les erreurs, car une performance
globale ne montre pas à elle seule les cas difficiles. »

## 10. Interface, investigation et exports

**À quoi sert ce composant ?** Il rend la démonstration utilisable sans commandes
techniques une fois l'environnement installé.

**Comment fonctionne-t-il ?** Streamlit expose le tableau de bord, l'import et
l'analyse, l'investigation, l'évaluation et les scénarios. Les boutons de
démonstration chargent de vrais JSON et appellent le pipeline. Sélectionner une
alerte montre identité, fenêtre, IP, actions, compteurs, règles et score ML.
Les exports CSV conservent les résultats calculés pour les analyser ailleurs.

**Exemple d'entrée/sortie.** Cliquer « Scénario A » lit ses événements, exécute
les deux moteurs et permet d'examiner les `AttachUserPolicy` et `PutUserPolicy`
associés. Le résultat n'est pas choisi par le bouton.

**Pourquoi Streamlit ?** Il permet une interface de données interactive en
Python, avec peu de code d'infrastructure. Plotly fournit des graphiques
interactifs adaptés à la chronologie et aux comparaisons.

**Réponse au jury.** « Je peux passer du résumé à l'événement qui justifie une
alerte. Le tableau de bord ne remplace pas l'analyse humaine. »

## 11. Tests et reproductibilité

**À quoi sert ce composant ?** Il vérifie que les résultats proviennent des
bonnes données et que les modules respectent les mêmes conventions.

**Comment fonctionne-t-il ?** pytest couvre validation, données vides,
compteurs, règles, sauvegarde, prédiction, métriques et démonstrations. Les tests
du dataset vérifient aussi labels externes exhaustifs, dates séparées, UUID
disjoints et reproduction exacte. Les dépendances sont figées et les graines
enregistrées. Les versions et les données doivent rester identiques pour
comparer deux exécutions.

**Exemple d'entrée/sortie.** Une création de clé placée après les appels ne doit
pas déclencher R02. Ajouter une colonne `label` à une table ne doit pas modifier
la matrice d'entrée ML. `python -m pytest` exécute ces assertions et signale
explicitement les échecs éventuels.

**Pourquoi pytest ?** Il rend les invariants lisibles et permet de rejouer la
vérification sur une nouvelle machine.

**Réponse au jury.** « Les tests prouvent des propriétés précises du code. Ils
ne prouvent pas une généralisation à une infrastructure AWS réelle. »

## 12. Limites et pistes de travail

- Les événements sont synthétiques, avec des scénarios conçus dans le même
  laboratoire. Un test indépendant dans le temps ne supprime pas ce biais.
- Les scénarios subtils peuvent ressembler à des changements autorisés : un
  faux négatif est possible et doit rester visible.
- Un administrateur légitime peut dépasser un seuil : une alerte peut donc être
  un faux positif. Les intentions et autorisations ne sont pas entièrement
  observables dans les sept compteurs.
- Le modèle global ne compare pas une identité à son propre historique. Une IP
  rare ou un privilège précis n'est pas directement modélisé.
- Les compteurs peuvent être corrélés et favorisent certains motifs. La
  fenêtre fixe peut fragmenter une séquence, particulièrement pour R02.
- Les erreurs comptées ne prouvent pas une attaque, et une réussite API ne
  prouve pas qu'une opération était autorisée organisationnellement.
- Des logs réels demanderaient une analyse des rôles, du contexte MFA, des
  politiques, de la dérive, de la qualité de collecte et de la distribution des
  charges avant tout déploiement.

**Phrase de conclusion orale.** « CloudTrail Sentinel est un laboratoire de
détection et de comparaison, avec des résultats traçables. Une anomalie est une
priorité d'investigation, pas une preuve de compromission. »
