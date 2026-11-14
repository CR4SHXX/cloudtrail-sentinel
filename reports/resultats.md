# Résultats expérimentaux calculés

Généré par `python -m scripts.evaluate`. Aucun score ni verdict n'est saisi manuellement.

Test : **2484 événements IAM**, **211 fenêtres** (181 normales, 30 suspectes), 12 identités. Fenêtres de 15 minutes en UTC.

| Méthode | Précision | Rappel | F1 | FPR | TP | FP | TN | FN |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Règles | 85.71% | 80.00% | 0.8276 | 2.21% | 24 | 4 | 177 | 6 |
| Isolation Forest | 96.00% | 80.00% | 0.8727 | 0.55% | 24 | 1 | 180 | 6 |

Seuil Isolation Forest : **0.668156**. Score = `-score_samples`, anomalie si score strictement supérieur au seuil. Le test n'est pas utilisé pour choisir ce seuil.

## Résultats par scénario

Le rappel ci-dessous porte sur les épisodes, et le tableau précédent sur les fenêtres.

| Méthode | Scénario | Détectés / total | Manqués | Délai moyen des détectés |
|---|---|---:|---:|---:|
| Isolation Forest | A | 8 / 10 | 2 | 13.76 min |
| Isolation Forest | B | 8 / 10 | 2 | 14.20 min |
| Isolation Forest | C | 8 / 10 | 2 | 13.82 min |
| Règles | A | 8 / 10 | 2 | 13.76 min |
| Règles | B | 8 / 10 | 2 | 14.20 min |
| Règles | C | 8 / 10 | 2 | 13.82 min |

Délai estimé hors ligne : fin de la première fenêtre signalée moins début du scénario. Les scénarios manqués ont un délai absent. Livraison CloudTrail, ingestion et calcul exclus.

## Erreurs observées

| Méthode | Erreur | Type de scénario | Fenêtres |
|---|---|---|---:|
| Isolation Forest | FN | A | 2 |
| Isolation Forest | FN | B | 2 |
| Isolation Forest | FN | C | 2 |
| Isolation Forest | FP | authorized_admin | 1 |
| Règles | FN | A | 2 |
| Règles | FN | B | 2 |
| Règles | FN | C | 2 |
| Règles | FP | authorized_admin | 4 |

Les opérations administratives autorisées et les changements d'IP peuvent satisfaire des règles de sécurité ou paraître rares dans la distribution apprise. Les variantes suspectes discrètes recouvrent les comportements normaux dans les sept compteurs. La sémantique des permissions et l'intention ne sont pas des features du modèle.

Ces observations contextualisent les erreurs ; elles ne constituent pas une attribution causale du score Isolation Forest.

## Reproductibilité et portée

Python 3.11.15 ; scikit-learn 1.6.1. Paramètres, versions et empreintes complètes : `evaluation.json` ; toutes les fenêtres : `predictions.csv` ; preuves et erreurs : `errors.csv` ; chronologie : `detection_delays.csv`.

Ces résultats concernent uniquement des données synthétiques. Ils ne prouvent aucune performance en production AWS.
