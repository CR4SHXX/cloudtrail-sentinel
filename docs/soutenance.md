# Soutenance : démonstration de sept minutes

## Préparation avant le chronomètre

Suivre le README pour installer Python 3.11, générer les données, entraîner le
modèle et exécuter les tests. Double-cliquer ensuite sur
`Lancer_CloudTrail_Sentinel.bat` pour ouvrir l'interface HTML locale sur
`http://localhost:8000`. Vérifier que les quatre démonstrations et l'onglet
d'évaluation s'ouvrent. Garder les résultats calculés
de `reports/` disponibles. Une détection manquée doit être montrée comme telle,
sans changer le seuil pendant la démonstration.

Préparer le schéma de `docs/architecture.md` et repérer une alerte de la famille A.
Le rapport et les métadonnées donnent les paramètres exacts de l'exécution.
Cette fiche ne fixe aucun résultat de performance à réciter.

## Déroulé minuté

| Temps | Action à l'écran | Message à faire passer |
|---|---|---|
| 00:00-00:40 | Titre du dashboard | « Les journaux CloudTrail décrivent les appels API AWS. Nous cherchons des activités IAM inhabituelles qui peuvent mériter une investigation. » |
| 00:40-01:15 | Schéma d'architecture | « Les mêmes événements passent par validation, regroupement par identité et fenêtres de quinze minutes, puis par deux moteurs : règles et Isolation Forest. » |
| 01:15-02:00 | Charger l'activité normale, examiner les résultats | « Ce bouton charge un vrai JSON. Les opérations normales incluent aussi une modification autorisée. Un éventuel signalement serait à examiner comme faux positif. » |
| 02:00-03:20 | Charger le scénario A, afficher les verdicts des deux méthodes | « Cette séquence modifie les permissions. Les règles cherchent des conditions explicites ; le modèle mesure une rareté statistique à partir de sept compteurs. Le résultat affiché vient du calcul. » |
| 03:20-04:20 | Ouvrir une alerte et sa chronologie | Montrer identité, période, IP, appels de privilèges, eventID et compteurs. « Ces observations justifient l'investigation ; elles ne prouvent pas une compromission ni une cause unique du score ML. » |
| 04:20-05:35 | Onglet d'évaluation, tableau et matrices | Lire les vraies valeurs de précision, rappel, F1 et FPR. Montrer au moins une erreur dans la liste calculée et expliquer son contexte. Mentionner les scénarios manqués et le délai à fermeture des fenêtres. |
| 05:35-06:20 | Charger B puis C si le temps le permet | « B associe création de clé et appels rapprochés ; C combine volume, diversité et erreurs. Certains cas subtils peuvent rester normaux pour un détecteur. » |
| 06:20-07:00 | Revenir à la comparaison et conclure | « Les données sont synthétiques, le modèle est global et les fenêtres peuvent découper une séquence. Ce laboratoire montre une méthode reproductible, pas une performance prouvée en production. Une anomalie reste une hypothèse. » |

Si une démonstration produit un verdict inattendu, garder le résultat à l'écran :
comparer les compteurs aux conditions des règles et au seuil ML. Cette démarche
montre la compréhension du système mieux qu'une affirmation de détection
systématique. Ne pas modifier les labels ou présenter une valeur attendue comme
une mesure obtenue.

## Questions du jury : quinze réponses courtes

**1. Pourquoi CloudTrail et IAM ?**

CloudTrail enregistre les appels API et leur contexte. IAM contrôle les
identités et permissions : une activité inhabituelle peut avoir un impact sur
l'accès à de nombreuses ressources.

**2. Une anomalie signifie-t-elle qu'une attaque a eu lieu ?**

Non. Elle signifie qu'un comportement est atypique ou correspond à une règle.
Une maintenance légitime peut déclencher une alerte ; il faut examiner le
contexte et les autorisations.

**3. Quelle différence entre les règles et le Machine Learning ?**

Les règles appliquent des conditions écrites à l'avance. Isolation Forest
apprend une distribution de fenêtres normales et peut signaler des combinaisons
rares sans règle dédiée. Les deux méthodes peuvent se tromper différemment.

**4. Comment fonctionne Isolation Forest ?**

Il construit des arbres avec des coupures aléatoires. Les observations isolées
avec moins de coupures sont jugées plus atypiques. Il ne reconnaît pas des
signatures d'attaques nommées.

**5. Pourquoi cet algorithme plutôt que du Deep Learning ?**

Les données sont tabulaires, les volumes modestes et les ressources limitées.
Isolation Forest fonctionne sans classes suspectes à apprendre et reste simple
à reproduire et expliquer.

**6. Quelles sont les entrées du modèle ?**

Sept compteurs par identité et fenêtre : volume, diversité des actions, échecs,
actions sensibles, diversité des IP, activité hors horaires et modifications de
privilèges. Ni les labels, ni les noms d'utilisateur, ni les eventID ne sont des
features.

**7. Le modèle connaît-il les habitudes de chaque utilisateur ?**

Il regroupe les événements par utilisateur, mais le modèle appris est global.
Il ne stocke pas un profil historique individuel et ne sait pas qu'une IP est
nouvelle pour cette personne. C'est une limite du laboratoire.

**8. L'apprentissage est-il vraiment non supervisé avec des labels disponibles ?**

Le modèle ne reçoit pas les classes d'attaque. Nous sélectionnons un jeu normal
connu pour apprendre et calibrer le seuil. Les labels du test sont lus
séparément pour calculer les métriques, jamais pour prédire.

**9. Comment le seuil est-il choisi ?**

Sur un jeu de validation normal indépendant, nous prenons le quantile supérieur
à 98 % des scores avec `higher`, puis signalons `score > seuil`. La cible de
2 % de faux positifs concerne la validation ; elle n'est pas garantie sur le
test.

**10. Que signifie `contamination="auto"` ici ?**

scikit-learn utilise ce paramètre pour son décalage interne. Nous calculons
`-score_samples` et appliquons un seuil calibré séparément ; nous n'utilisons
pas le verdict automatique de `predict` comme seuil final.

**11. Le score est-il une probabilité de cyberattaque ?**

Non. C'est un indice statistique d'anomalie, croissant dans notre convention.
Les compteurs affichés décrivent le contexte ; ils ne constituent pas une
explication causale exacte du score.

**12. Comment évitez-vous la fuite de données ?**

Train, validation et test ont des dates et épisodes distincts. Les labels sont
dans des sidecars. Le modèle accepte une liste blanche de features numériques.
Le seuil n'est pas ajusté après observation du test.

**13. Que mesurent précision, rappel, F1 et FPR ?**

La précision mesure la part de suspects parmi les alertes. Le rappel mesure la
part de suspects détectés. F1 combine les deux. Le FPR mesure la part de fenêtres
normales signalées. Les deux moteurs utilisent les mêmes fenêtres de test.

**14. Quelles limites ont R02, R04 et le délai de détection ?**

R02 exige une clé créée avec succès puis des appels dans la même fenêtre ; elle
ne prouve pas que cette clé a servi. R04 observe plusieurs IP dans la fenêtre,
sans historique de réputation. Le délai va du début simulé du scénario à la
fermeture de la première fenêtre alertée ; il exclut livraison CloudTrail et
latence opérationnelle.

**15. Pourquoi existe-t-il des faux positifs et des faux négatifs, et peut-on généraliser ?**

Un administrateur légitime peut dépasser un seuil ; un suspect subtil peut
ressembler au normal. Les données synthétiques et le modèle global limitent la
généralisation. Il faudrait évaluer des traces réelles autorisées, leurs
contextes et leur dérive avant un usage opérationnel.
