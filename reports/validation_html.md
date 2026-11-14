# Vérification de l'interface HTML

Vérifications exécutées le 9 novembre 2026 sous Windows, Python 3.11.15.

| Contrôle | Résultat réel |
|---|---|
| Suite complète pytest, interfaces HTML et Streamlit incluses | **123 tests réussis en 59,35 s**, aucun échec, aucune erreur, aucun test ignoré |
| Tests du service HTML et des routes HTTP seuls | **28 tests réussis en 13,58 s** |
| `node --check web/app.js` | Syntaxe valide |
| `python -m py_compile web_app.py` | Compilation réussie |
| Parcours navigateur Edge | Cinq onglets, quatre démonstrations, import JSON, téléchargement CSV et évaluation vérifiés |
| Import JSON invalide | Erreur HTTP 400 affichée ; analyse précédente conservée |
| Nom de fichier contenant une balise HTML | Affiché comme texte ; aucun élément HTML injecté |
| Pagination du test de 211 fenêtres | 100 lignes, 100 lignes, puis 11 lignes |
| Mobile, largeur de 390 pixels | Largeur du document de 390 pixels ; défilement des tableaux et graphiques limité à leurs conteneurs |
| Erreurs JavaScript du navigateur | Aucune |

La console du navigateur contient le HTTP 400 attendu du test volontaire d'import invalide. Il ne s'agit pas d'une erreur JavaScript.

La commande de la suite complète était :

```powershell
.\.venv\Scripts\python.exe -m pytest -q --basetemp=tmp/pytest-html-final --junitxml=reports/pytest-html-results.xml
```

Les 28 tests HTML sont compris dans les 123 tests : ces nombres ne s'additionnent pas. Les connexions locales des tests HTTP ont nécessité l'autorisation des sockets dans le sandbox de vérification. Sur une session Windows habituelle, le serveur utilise seulement `127.0.0.1`.

Les tests HTML comparent les scores affichables aux résultats réels de scikit-learn, vérifient les événements justificatifs, l'association des exports à leur identifiant d'analyse et les contrôles du test indépendant. Les routes de fichiers sont limitées aux trois assets web ; les origines et hôtes étrangers ainsi que les imports de plus de 10 Mio sont refusés.

## Résultats de référence inchangés

| Méthode | TP | FP | TN | FN | Précision | Rappel | F1 | FPR |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Règles | 24 | 4 | 177 | 6 | 85,71 % | 80,00 % | 0,8276 | 2,21 % |
| Isolation Forest | 24 | 1 | 180 | 6 | 96,00 % | 80,00 % | 0,8727 | 0,55 % |

L'interface HTML appelle les mêmes fonctions de détection et d'évaluation que les scripts. Aucun verdict et aucune métrique ne sont codés en dur dans la page. Les libellés sont fixes ; aucun modèle de langage ni service de génération de texte n'est appelé.

Captures vérifiées dans `reports/screenshots/` : `html_dashboard.png`, `html_demos.png`, `html_investigation.png`, `html_evaluation.png`, `html_mobile.png`. Le rapport PDF initial reste inchangé : le protocole expérimental et les deux moteurs qu'il décrit restent les mêmes, et l'interface Streamlit initiale est conservée.
