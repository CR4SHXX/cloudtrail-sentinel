"""Construit un rapport académique de dix pages à partir des résultats calculés.

Exécution : python -m scripts.build_report
Nécessite requirements-docs.txt. Aucune métrique n'est codée en dur.
"""
from __future__ import annotations

import argparse
import csv
from html import escape
import json
from pathlib import Path

from pypdf import PdfReader
from reportlab.graphics.shapes import Drawing, Rect, String
from reportlab.lib import colors
from reportlab.lib.enums import TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.platypus import Paragraph, PageBreak, SimpleDocTemplate, Spacer, Table, TableStyle

from src.config import ROOT


NAVY = colors.HexColor("#10243A")
TEAL = colors.HexColor("#087F83")
PALE = colors.HexColor("#EEF5F7")
GRAY = colors.HexColor("#516373")
RED = colors.HexColor("#B45337")
PAGE_WIDTH, PAGE_HEIGHT = A4
CONTENT_WIDTH = PAGE_WIDTH - 100


def pct(value):
    return "Non définie" if value is None else f"{100 * float(value):.1f} %"


def number(value):
    return f"{int(value):,}".replace(",", " ")


def minutes(value):
    return "Non détecté" if value is None else f"{float(value) / 60:.1f} min"


def _fonts():
    candidates = [
        (Path("C:/Windows/Fonts/arial.ttf"), Path("C:/Windows/Fonts/arialbd.ttf")),
        (Path("/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf"), Path("/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf")),
    ]
    for regular, bold in candidates:
        if regular.exists() and bold.exists():
            pdfmetrics.registerFont(TTFont("Sentinel", str(regular)))
            pdfmetrics.registerFont(TTFont("SentinelBold", str(bold)))
            return "Sentinel", "SentinelBold"
    return "Helvetica", "Helvetica-Bold"


class Report:
    def __init__(self):
        self.font, self.bold = _fonts()
        self.story = []
        self.markdown = ["# CloudTrail Sentinel\n\nRapport expérimental - EMSI, 5e année - Intelligence Artificielle pour la Cybersécurité\n"]
        self.body = ParagraphStyle(
            "Body", fontName=self.font, fontSize=9.7, leading=13.5,
            textColor=NAVY, spaceAfter=8, alignment=TA_LEFT,
        )
        self.heading = ParagraphStyle(
            "Heading", parent=self.body, fontName=self.bold, fontSize=12,
            leading=15, textColor=TEAL, spaceBefore=8, spaceAfter=7,
        )
        self.title_style = ParagraphStyle(
            "Title", parent=self.body, fontName=self.bold, fontSize=22,
            leading=26, spaceAfter=14,
        )
        self.small = ParagraphStyle("Small", parent=self.body, fontSize=8.2, leading=11, spaceAfter=6)
        self.cell = ParagraphStyle("Cell", parent=self.body, fontSize=8.4, leading=11, spaceAfter=0)

    def page(self, index, title, subtitle):
        if index > 1:
            self.story.append(PageBreak())
        self.story.append(Paragraph(f"{index:02d} / RAPPORT EXPÉRIMENTAL", self.small))
        self.story.append(Paragraph(escape(title), self.title_style))
        self.story.append(Paragraph(escape(subtitle), self.small))
        self.story.append(Spacer(1, 8))
        self.markdown.append(f"\n## {index}. {title}\n\n*{subtitle}*\n")

    def p(self, text):
        self.story.append(Paragraph(escape(text), self.body))
        self.markdown.append(text + "\n")

    def h(self, text):
        self.story.append(Paragraph(escape(text), self.heading))
        self.markdown.append("### " + text + "\n")

    def table(self, header, rows, widths=None):
        data = [header] + rows
        cells = [[Paragraph(escape(str(cell)), self.cell) for cell in row] for row in data]
        table = Table(cells, colWidths=widths or [CONTENT_WIDTH / len(header)] * len(header), repeatRows=1, hAlign="LEFT")
        table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), PALE),
            ("LINEBELOW", (0, 0), (-1, 0), 1, TEAL),
            ("LINEBELOW", (0, 1), (-1, -1), 0.35, colors.HexColor("#D9E4E8")),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("LEFTPADDING", (0, 0), (-1, -1), 7),
            ("RIGHTPADDING", (0, 0), (-1, -1), 7),
            ("TOPPADDING", (0, 0), (-1, -1), 6),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
        ]))
        self.story.extend([table, Spacer(1, 9)])
        self.markdown.extend([
            "| " + " | ".join(map(str, header)) + " |",
            "| " + " | ".join("---" for _ in header) + " |",
            *["| " + " | ".join(str(cell).replace("|", "/") for cell in row) + " |" for row in rows],
            "",
        ])

    def note(self, text):
        self.story.append(Paragraph(escape(text), self.small))
        self.markdown.append("*" + text + "*\n")

    def comparison(self, metrics):
        drawing = Drawing(CONTENT_WIDTH, 125)
        methods = ["Règles", "Isolation Forest"]
        for index, (key, label) in enumerate([( "precision", "Précision"), ("recall", "Rappel"), ("f1", "F1"), ("fpr", "FPR")]):
            y = 111 - index * 26
            drawing.add(String(0, y, label, fontName=self.bold, fontSize=9, fillColor=NAVY))
            for method_index, method in enumerate(methods):
                value = metrics[method][key]
                if value is None:
                    continue
                baseline = y - method_index * 12 - 2
                color = TEAL if method_index == 0 else NAVY
                drawing.add(Rect(78, baseline, float(value) * 285, 8, fillColor=color, strokeColor=None))
                drawing.add(String(370, baseline, pct(value), fontName=self.font, fontSize=8, fillColor=NAVY))
        drawing.add(Rect(79, 0, 8, 8, fillColor=TEAL, strokeColor=None))
        drawing.add(String(92, 0, "Règles", fontName=self.font, fontSize=8, fillColor=NAVY))
        drawing.add(Rect(170, 0, 8, 8, fillColor=NAVY, strokeColor=None))
        drawing.add(String(183, 0, "Isolation Forest", fontName=self.font, fontSize=8, fillColor=NAVY))
        self.story.extend([drawing, Spacer(1, 9)])

    def confusion(self, metrics):
        drawing = Drawing(CONTENT_WIDTH, 170)
        for index, method in enumerate(["Règles", "Isolation Forest"]):
            x = 15 + index * 250
            record = metrics[method]
            drawing.add(String(x, 163, method, fontName=self.bold, fontSize=10, fillColor=NAVY))
            drawing.add(String(x + 45, 145, "Prédiction : normal / suspect", fontName=self.font, fontSize=7.5, fillColor=GRAY))
            for col in range(2):
                for row in range(2):
                    key = [["tn", "fp"], ["fn", "tp"]][row][col]
                    left, bottom = x + 48 + 77 * col, 63 - 48 * row
                    fill = PALE if row == col else colors.HexColor("#F9EAE3")
                    drawing.add(Rect(left, bottom, 73, 44, fillColor=fill, strokeColor=colors.white))
                    drawing.add(String(left + 7, bottom + 28, key.upper(), fontName=self.font, fontSize=8, fillColor=GRAY))
                    drawing.add(String(left + 7, bottom + 9, str(record[key]), fontName=self.bold, fontSize=13, fillColor=NAVY))
            drawing.add(String(x, 88, "Normal", fontName=self.font, fontSize=7.5, fillColor=GRAY))
            drawing.add(String(x, 40, "Suspect", fontName=self.font, fontSize=7.5, fillColor=GRAY))
        self.story.extend([drawing, Spacer(1, 4)])

    def footer(self, canvas, doc):
        canvas.saveState()
        canvas.setStrokeColor(TEAL)
        canvas.setLineWidth(1.3)
        canvas.line(50, PAGE_HEIGHT - 39, PAGE_WIDTH - 50, PAGE_HEIGHT - 39)
        canvas.setFont(self.bold, 8)
        canvas.setFillColor(NAVY)
        canvas.drawString(50, PAGE_HEIGHT - 29, "CLOUDTRAIL SENTINEL")
        canvas.setFont(self.font, 8)
        canvas.setFillColor(GRAY)
        canvas.drawRightString(PAGE_WIDTH - 50, PAGE_HEIGHT - 29, "EMSI | IA pour la cybersécurité")
        canvas.setStrokeColor(colors.HexColor("#D9E4E8"))
        canvas.line(50, 39, PAGE_WIDTH - 50, 39)
        canvas.setFont(self.font, 7.5)
        canvas.drawString(50, 26, "Laboratoire local - données synthétiques - résultats calculés")
        canvas.drawRightString(PAGE_WIDTH - 50, 26, f"{doc.page} / 10")
        canvas.restoreState()


def build_report(output=ROOT / "output/pdf/rapport_cloudtrail_sentinel.pdf"):
    summary = json.loads((ROOT / "reports/evaluation.json").read_text(encoding="utf-8"))
    metadata = json.loads((ROOT / "models/isolation_forest.metadata.json").read_text(encoding="utf-8"))
    manifest = json.loads((ROOT / "data/manifest.json").read_text(encoding="utf-8"))
    with (ROOT / "reports/errors.csv").open(encoding="utf-8-sig", newline="") as stream:
        errors = list(csv.DictReader(stream))
    config = summary["configuration"]
    datasets = manifest["datasets"]
    metrics = {row["method"]: row for row in summary["metrics"]}
    by_scenario = summary["by_scenario"]
    window = config["window_minutes"]
    report = Report()

    report.page(1, "Détecter des comportements IAM inhabituels", "Projet académique de 5e année - Intelligence Artificielle pour la Cybersécurité - EMSI")
    report.p("CloudTrail Sentinel analyse des événements AWS CloudTrail simulés afin de repérer des activités IAM qui méritent une investigation. IAM gouverne les identités et leurs permissions. Une modification de politique, une création de clé ou une succession de refus d'accès peuvent accompagner un abus de privilèges. Ces mêmes opérations peuvent aussi appartenir à une maintenance autorisée : leur présence seule ne suffit donc pas à conclure à une compromission.")
    report.h("Problématique et hypothèse")
    report.p("La question expérimentale est la suivante : sur un laboratoire reproductible, dans quelle mesure un modèle d'anomalies complète-t-il une baseline de règles explicites ? Les règles traduisent quatre hypothèses de sécurité connues. Isolation Forest apprend la distribution de sept mesures comportementales normales, puis attribue un score aux nouvelles fenêtres. Les deux méthodes reçoivent exactement les mêmes événements et sont comparées sur la même unité d'analyse.")
    report.p(f"L'exécution étudiée traite {number(summary['n_events'])} événements de test provenant de {number(summary['n_identities'])} identités, regroupés en {number(summary['n_windows'])} fenêtres de {window} minutes. La vérité terrain distingue {number(summary['n_anomalous_windows'])} fenêtres suspectes et {number(summary['n_normal_windows'])} fenêtres normales. Les chiffres du rapport proviennent des exports expérimentaux produits par le pipeline, puis sont insérés automatiquement lors de sa construction.")
    report.table(["Moteur", "Précision", "Rappel", "F1", "FPR"], [[method, pct(row['precision']), pct(row['recall']), pct(row['f1']), pct(row['fpr'])] for method, row in metrics.items()], [135, 90, 90, 90, 90])
    report.h("Périmètre et contribution")
    report.p("Le livrable associe un générateur déterministe, une validation structurée, un moteur de règles, un modèle sauvegardé, un protocole de comparaison et une interface d'investigation. Il fonctionne localement, sans compte AWS, service payant ou appel à un LLM. L'objectif pédagogique est de suivre le passage du journal brut à la décision et d'expliquer les erreurs observées, avec des événements justificatifs consultables.")
    report.p("Ces résultats décrivent une simulation contrôlée. Ils ne mesurent ni la diversité d'une organisation réelle ni la capacité à découvrir des attaques inconnues en production. Une alerte reste une hypothèse à examiner. La priorité est une chaîne simple, vérifiable et compréhensible, dont chaque résultat peut être relié à ses données d'entrée.")

    report.page(2, "Contexte, architecture et flux", "Du journal AWS à une décision consultable et traçable")
    report.p("AWS CloudTrail journalise des actions réalisées sur un compte AWS, notamment les appels API de gestion. Les champs eventTime, eventName, eventSource et userIdentity permettent de reconstruire qui a demandé quelle opération et quand. sourceIPAddress, requestParameters et errorCode apportent du contexte. Une entrée décrit une demande et éventuellement son échec ; elle ne garantit pas qu'une modification sensible a réussi.")
    report.p("Le laboratoire cible uniquement iam.amazonaws.com. Les événements d'autres services peuvent être structurellement valides, mais sont exclus de l'analyse IAM avec un comptage explicite. L'identité d'agrégation est l'ARN observé ; en son absence, un couple compte et principalId doit permettre une identification non ambiguë. Pour les rôles assumés, l'ARN peut représenter une session : la portée de l'identité doit donc être expliquée lors de toute extension à des journaux réels.")
    report.table(["Étape", "Responsabilité et sortie"], [
        ["Validation", "JSON Records ou tableau ; champs vérifiés avec Pydantic, dates conscientes du fuseau, eventID uniques."],
        ["Prétraitement", "Filtrage IAM, conversion UTC, tri et indicateurs d'action sensible, privilège et horaires."],
        ["Agrégation", f"Une ligne par identité et fenêtre fixe de {window} minutes ; sept caractéristiques numériques."],
        ["Détection", "Règles avec preuves et score Isolation Forest avec seuil normal de validation."],
        ["Exploitation", "Streamlit affiche chronologie, alertes, événements, comparaison et exports CSV."],
    ], [100, 395])
    report.h("Une logique partagée")
    report.p("L'interface et les scripts appellent le même pipeline. Les pages de démonstration chargent de véritables fichiers JSON et recalculent les prédictions ; aucun verdict d'écran n'est préenregistré. Les résultats de chaque fenêtre conservent la liste des eventID, ce qui relie le score, les règles déclenchées et les journaux présentés à l'analyste. La vérité terrain est lue uniquement par le protocole d'évaluation.")
    report.p("Python 3.11, pandas, NumPy, Pydantic, scikit-learn, joblib et Streamlit constituent une architecture proportionnée à un PC étudiant. Une base de données et une infrastructure distribuée n'apporteraient pas de bénéfice au volume de ce laboratoire. La configuration centralise les fenêtres, horaires, seuils de règles et paramètres d'apprentissage ; les chemins sont résolus depuis la racine du projet.")
    report.p("La séparation entre importation, calcul, détection et présentation facilite les vérifications. Une erreur de structure provoque un rejet explicite du fichier au lieu de supprimer silencieusement certains événements, car une suppression non signalée pourrait modifier les scores et fausser les dénominateurs des métriques.")

    report.page(3, "Dataset et protocole expérimental", "Variabilité normale, scénarios suspects et séparation temporelle")
    report.p(f"Le générateur utilise une graine fixe ({manifest['seed']}) pour reproduire les séquences, horaires, adresses fictives et identifiants d'événement. Les identités persistent entre sessions. Les événements reprennent les principaux champs CloudTrail ; les adresses de documentation et le compte fictif évitent de dépendre d'une infrastructure externe. Les labels et scénarios sont conservés dans des fichiers sidecars séparés des journaux.")
    report.table(["Partition", "Événements", "Sessions", "Période UTC"], [
        [name, number(datasets[name]['events']), number(datasets[name]['sessions']), f"{datasets[name]['first_event'][:10]} au {datasets[name]['last_event'][:10]}"]
        for name in ["train", "validation", "test"]
    ], [100, 95, 80, 220])
    report.p("L'entraînement contient uniquement des comportements normaux. La validation normale est ultérieure et sert à calibrer le seuil. Le test est encore postérieur ; il n'est chargé ni pour apprendre les arbres ni pour choisir le seuil. Un scénario généré reste dans sa partition. Les contrôles du script de comparaison vérifient la provenance, les empreintes et la séparation chronologique des fichiers afin de rendre ce protocole auditable.")
    report.h("Trois familles suspectes")
    report.p("A simule des modifications inhabituelles de privilèges : AttachUserPolicy, PutUserPolicy et AttachRolePolicy. B simule une création de clé suivie d'appels IAM rapprochés, parfois avec plusieurs IP. C simule un volume élevé d'opérations variées, avec des refus d'accès et une activité hors horaires. Ces familles explorent respectivement permissions, identifiants et fréquence, trois dimensions différentes d'un comportement IAM.")
    counts = datasets['test']['scenario_counts']
    report.table(["Scénario test", "Nombre", "Intérêt expérimental"], [
        ["A / B / C", " / ".join(str(counts.get(key, 0)) for key in "ABC"), "Répétitions d'intensité variable, dont des cas subtils."],
        ["Administration autorisée", counts.get('authorized_admin', 0), "Mesurer les alertes sur de vrais changements légitimes simulés."],
        ["Pic normal / rotation IP", f"{counts.get('normal_peak', 0)} / {counts.get('authorized_ip_rotation', 0)}", "Tester la confusion entre variation normale et anomalie."],
    ], [150, 80, 265])
    report.p("Les exemples normaux incluent des consultations, des changements autorisés, des pics de lecture et des rotations d'IP. Ils sont présents dès l'entraînement pour éviter une normalité artificiellement uniforme. Les intensités suspectes varient : certaines séquences peuvent rester sous les seuils ou ressembler à la population normale. Leur éventuelle non-détection est conservée dans les résultats, ce qui permet de discuter les limites plutôt que de sélectionner seulement des cas faciles.")
    report.note("Un label est une vérité terrain de simulation : il décrit l'intention du générateur, pas une preuve issue d'une enquête réelle.")

    report.page(4, "Prétraitement et caractéristiques", "Sept mesures numériques, aucun identifiant ou label dans le modèle")
    report.p(f"Après validation, les événements sont convertis en UTC et triés chronologiquement. Ils sont regroupés par identité dans des fenêtres fixes semi-ouvertes de {window} minutes : un événement placé exactement à la borne de fin appartient à la fenêtre suivante. Aucune fenêtre vide n'est créée. Cette unité commune évite de comparer un moteur par événement et l'autre par session, ce qui produirait des métriques incompatibles.")
    report.table(["Caractéristique", "Définition et justification"], [
        ["event_count", "Nombre total d'appels IAM ; renseigne sur l'intensité d'activité."],
        ["unique_actions", "Nombre d'actions distinctes ; donne une mesure simple de diversité."],
        ["failed_requests", "Appels avec errorCode ; distingue l'activité réussie des tentatives en échec."],
        ["sensitive_actions", "Actions appartenant à une liste explicite d'opérations sensibles."],
        ["unique_source_ips", "Nombre d'IP distinctes observées dans la fenêtre ; aucune réputation IP."],
        ["off_hours_events", f"Appels hors {config['business_start_hour']:02d} h - {config['business_end_hour']:02d} h UTC ; horaires conventionnels du laboratoire."],
        ["privilege_changes", "Tentatives d'opérations modifiant des permissions ; inclut les demandes échouées."],
    ], [140, 355])
    report.p("L'entrée numérique est sélectionnée par une liste blanche de sept colonnes. eventID, ARN, IP brute, nom du scénario et label sont exclus. Les identifiants servent à regrouper et retrouver les événements, sans devenir des dimensions apprises. Les labels restent dans un autre fichier. Cette séparation réduit une fuite directe de vérité terrain qui rendrait l'évaluation artificiellement favorable.")
    report.p("Le modèle est un modèle global de la population normale. Il ne construit pas un historique individuel pour chaque utilisateur : l'identité est la clé d'agrégation, puis elle est retirée des variables numériques. Une fenêtre atypique pour un utilisateur donné peut donc sembler ordinaire dans la population ; inversement, un administrateur rare peut être signalé. Cette limite doit être distinguée d'une modélisation personnalisée des habitudes IAM.")
    report.h("Cohérence entraînement / prédiction")
    report.p("Le contrat de prétraitement sauvegardé décrit les colonnes, les horaires, les actions sensibles et la taille de fenêtre. Une modification de ce contrat demande un réentraînement. Les valeurs doivent être numériques, finies et positives ou nulles. Isolation Forest applique des partitions par variable ; une standardisation n'est pas nécessaire ici, car les dimensions sont des comptes dont les ordres de grandeur restent interprétables.")
    report.note("Expliquer un score consiste ici à montrer les mesures réellement observées et leur contexte normal. Aucune attribution causale d'une variable à la décision n'est calculée.")

    report.page(5, "Baseline : quatre règles explicites", "Des conditions déterministes, des seuils lisibles et des preuves")
    thresholds = config['rules']
    report.p("La baseline fournit un point de comparaison compréhensible. Chaque règle traduit une hypothèse précise et produit un identifiant, un nom, une description, une condition, une sévérité et la liste des événements justificatifs. Une fenêtre est suspecte pour cette méthode dès qu'au moins une règle se déclenche. Les règles ne lisent jamais les annotations du générateur.")
    report.table(["Règle", "Condition dans la même fenêtre", "Sévérité"], [
        ["R01 - privilèges", f"Au moins {thresholds['privilege_changes']} tentatives de modifications de permissions.", "Élevée"],
        ["R02 - clé puis activité", f"CreateAccessKey réussi, suivi d'au moins {thresholds['access_key_followup_events']} appels IAM strictement postérieurs.", "Élevée"],
        ["R03 - refus répétés", f"Au moins {thresholds['access_denied']} réponses AccessDenied ou AccessDeniedException.", "Moyenne"],
        ["R04 - IP et sensibilité", f"Au moins {thresholds['sensitive_ip_count']} IP distinctes et une action sensible.", "Moyenne"],
    ], [115, 300, 80])
    report.h("Pourquoi ces choix ?")
    report.p("R01 couvre des changements de permissions groupés, même si les tentatives échouent. R02 ajoute un ordre temporel : les lectures placées avant une création de clé ne satisfont pas la condition. Une création refusée ne prouve pas qu'un identifiant utilisable a été obtenu. R03 matérialise une répétition de refus, compatible avec une exploration ou une mauvaise configuration. R04 associe deux observations ; une seule IP externe ne déclenche pas cette règle.")
    report.p("R04 mesure une diversité d'IP à l'intérieur de la fenêtre. Elle ne détermine pas qu'une adresse serait historiquement inconnue ou malveillante. De même, R02 observe l'activité de l'identité après la création ; les seules caractéristiques retenues ne démontrent pas que la nouvelle clé a causé les appels suivants. Cette prudence évite de transformer une corrélation temporelle en conclusion d'enquête.")
    report.p("Les seuils sont configurables et doivent être défendus comme des hypothèses de laboratoire. Un administrateur autorisé peut dépasser R01 pendant un déploiement ; une rotation réseau peut déclencher R04. Les faux positifs sont attendus et quantifiés. Réduire un seuil augmente généralement la sensibilité au prix d'un volume d'alertes supérieur, mais l'effet exact dépend des données observées.")
    report.h("Portée et limites")
    report.p("Les conditions sont évaluées sur des fenêtres fixes et indépendantes. Une création de clé à la fin d'une fenêtre, suivie d'un pic dans la suivante, peut échapper à R02. Les règles couvrent des motifs connus et ne cherchent pas toute combinaison rare. Leur avantage est la traçabilité : un analyste peut relire les événements qui satisfont la condition et vérifier si une opération de maintenance l'explique.")

    report.page(6, "Isolation Forest : apprendre la normalité", "Un score statistique global et un seuil normal de validation")
    report.p("Isolation Forest construit un ensemble d'arbres de partitionnement aléatoire. À chaque branche, une variable et une valeur de coupure sont choisies pour diviser les observations. Une observation rare tend à être isolée après peu de divisions. Les longueurs de chemin moyennes fournissent donc une mesure de caractère atypique. L'algorithme convient à un tableau de comptes comportementaux et reste léger pour la taille du laboratoire.")
    params = metadata['parameters']
    report.table(["Paramètre", "Valeur de cette exécution", "Rôle"], [
        ["n_estimators", params['n_estimators'], "Nombre d'arbres ; stabilise l'estimation moyenne."],
        ["max_samples", params['max_samples'], "Sous-échantillon maximal par arbre ; maîtrise le coût."],
        ["contamination", params['contamination'], "Conserve l'offset standard ; la décision finale est recalibrée séparément."],
        ["random_state", params['random_state'], "Fixe l'aléatoire pour reproduire l'apprentissage."],
        ["Fenêtres train / validation", f"{metadata['training_windows']} / {metadata['validation_windows']}", "Apprentissage normal puis calibration normale indépendante."],
    ], [110, 120, 265])
    report.p("Le système utilise le score anomaly_score = -score_samples de scikit-learn. Plus il est élevé, plus la fenêtre est statistiquement atypique pour la forêt apprise. Il n'est pas une probabilité de cyberattaque et ne justifie pas un pourcentage de compromission. Le verdict final n'utilise pas directement predict : il compare ce score à un seuil explicite, propre au protocole de validation.")
    report.p(f"Le seuil est le quantile supérieur des scores normaux de validation correspondant à un budget cible de {pct(metadata['target_validation_fpr'])} de faux positifs. La règle finale est strictement score > seuil. La valeur obtenue est {metadata['threshold']:.6f} ; le taux effectivement observé sur la validation est {pct(metadata['observed_validation_fpr'])}. Les égalités au seuil sont normales. Un petit jeu de validation ou des scores identiques peuvent empêcher d'atteindre exactement le taux cible.")
    report.h("Entraînement, inférence et interprétation")
    report.p("Les arbres sont appris uniquement à partir des fenêtres normales de train. La validation fixe ensuite le seuil sans consulter les anomalies du test. À l'inférence, les mêmes sept variables sont calculées et le modèle sauvegardé attribue un score. Les labels du laboratoire servent seulement à contrôler les partitions et mesurer les résultats ; ils ne sont pas des variables d'entrée. La méthode est donc une détection d'anomalies non supervisée avec calibration normale.")
    report.p("Pour comprendre une alerte, l'interface montre les comptes observés et des références descriptives issues du train. Ces informations contextualisent la décision sans démontrer qu'une seule variable l'a causée. Une analyse de causalité ou une méthode d'attribution spécialisée constituerait un travail supplémentaire ; les observations du dashboard restent des éléments d'investigation.")

    report.page(7, "Évaluation commune et résultats", "Même test, mêmes fenêtres, deux décisions indépendantes")
    report.p("La vérité terrain d'une fenêtre est l'union de ses labels d'événements : la présence d'au moins un événement suspect rend la fenêtre suspecte. Les deux méthodes produisent chacune une décision binaire sur ce même ensemble. TP désigne une fenêtre suspecte détectée ; FN une fenêtre suspecte manquée ; FP une fenêtre normale signalée ; TN une fenêtre normale correctement laissée sans alerte.")
    report.p("La précision vaut TP / (TP + FP) et mesure la part d'alertes correspondant aux scénarios suspects. Le rappel vaut TP / (TP + FN) et mesure la part des fenêtres suspectes retrouvées. F1 est leur moyenne harmonique. Le taux de faux positifs vaut FP / (FP + TN). Il se distingue de la part de fausses alertes : son dénominateur est l'ensemble des fenêtres normales. Sans fenêtres normales, la FPR est non définie.")
    report.table(["Méthode", "Précision", "Rappel", "F1", "FPR"], [[method, pct(row['precision']), pct(row['recall']), pct(row['f1']), pct(row['fpr'])] for method, row in metrics.items()], [135, 90, 90, 90, 90])
    report.comparison(metrics)
    report.h("Matrices de confusion")
    report.confusion(metrics)
    for method, row in metrics.items():
        report.markdown.append(f"{method} : matrice [TN, FP ; FN, TP] = [{row['tn']}, {row['fp']} ; {row['fn']}, {row['tp']}].\n")
    report.p("Les graphiques sont construits avec les valeurs calculées, sans résultats saisis manuellement. Une F1 supérieure sur ce test signifie un meilleur compromis pour cette distribution synthétique. Le coût opérationnel d'une alerte ou d'un scénario manqué n'est pas modélisé par F1 ; ces coûts pourraient conduire à choisir un autre seuil dans une organisation réelle.")
    report.note("Les règles de décision sont figées avant le test. Les résultats de test ne servent pas à recalibrer automatiquement le modèle.")

    report.page(8, "Scénarios, erreurs et délai", "Comprendre ce qui est détecté et ce qui échappe aux moteurs")
    report.p("Le rappel par famille ci-dessous utilise les scénarios générés comme unité : un scénario est détecté si au moins une de ses fenêtres est signalée. Cette mesure complète les métriques par fenêtre et ne les remplace pas. Les délais moyens sont calculés uniquement sur les scénarios effectivement détectés ; les scénarios manqués conservent une valeur absente.")
    report.table(["Méthode", "Famille", "Détectés / total", "Rappel", "Délai moyen"], [
        [row['method'], row['scenario_type'], f"{row['detected']} / {row['scenarios']}", pct(row['recall']), minutes(row['mean_delay_seconds_detected'])]
        for row in by_scenario
    ], [125, 55, 115, 80, 120])
    report.p(f"Le délai est la différence entre le début réel du scénario et la fin de sa première fenêtre signalée. Il suppose que les fenêtres de {window} minutes sont closes avant la décision. Il inclut donc l'attente de fermeture, mais exclut les délais de livraison CloudTrail, d'ingestion et de calcul. Une simulation hors ligne de ce délai ne démontre pas une capacité de détection temps réel.")
    error_examples = []
    for method in ["Règles", "Isolation Forest"]:
        for kind in ["FP", "FN"]:
            matches = [row for row in errors if row.get('method') == method and row.get('error_type') == kind]
            if matches:
                row = matches[0]
                try:
                    types = ", ".join(json.loads(row['scenario_types']))
                except (ValueError, KeyError, TypeError):
                    types = "Voir export"
                error_examples.append([method, kind, types, f"{row.get('event_count', '?')} appels ; {row.get('privilege_changes', '?')} privilèges ; {row.get('failed_requests', '?')} échecs"])
    report.h("Exemples issus de l'export des erreurs")
    if error_examples:
        report.table(["Méthode", "Erreur", "Scénario", "Observations réelles"], error_examples, [105, 45, 125, 220])
    else:
        report.p("Aucune fenêtre FP ou FN n'apparaît dans les exports de cette exécution. Ce constat est limité à ce test et ne permet pas de conclure à l'absence d'erreurs en général.")
    report.p("Un faux positif doit être rapproché du scénario normal annoté et des événements justificatifs : une maintenance peut partager les compteurs d'une activité suspecte. Un faux négatif indique qu'un scénario ne satisfait pas les conditions retenues, ou que ses variables se situent dans une zone que la forêt juge normale. Les exemples affichés décrivent des observations ; ils ne prouvent pas à eux seuls la cause interne d'une prédiction ML.")
    report.p("Les exports complets conservent toutes les erreurs et les eventID associés. Cette traçabilité permet de revoir une décision, de formuler une amélioration et de la tester ensuite sur de nouvelles données. Ajuster les seuils après lecture de ces erreurs imposerait un nouveau test indépendant pour annoncer une nouvelle performance sans optimisme expérimental.")

    report.page(9, "Reproductibilité et démonstration", "Une chaîne locale, des artefacts identifiés et une investigation guidée")
    report.p("La reproduction commence par un environnement virtuel Python 3.11 et l'installation des versions fixées dans requirements.txt. Le générateur écrit les trois partitions et les démonstrations ; le script d'entraînement sauvegarde la forêt et ses métadonnées ; le script d'évaluation exporte les mesures. Streamlit charge ensuite ces artefacts locaux. Les dépendances de génération du présent PDF sont séparées dans requirements-docs.txt.")
    report.table(["Commande depuis la racine", "Résultat attendu"], [
        ["python -m scripts.generate_data", "JSON et sidecars reproductibles ; manifeste avec empreintes."],
        ["python -m scripts.train_model", "Modèle joblib, contrat, paramètres, seuil et provenance."],
        ["python -m scripts.evaluate", "CSV des prédictions, erreurs, métriques et délais ; synthèse JSON."],
        ["python -m pytest", "Exécution des vérifications ; le journal de commande indique les succès et échecs réels."],
        ["python -m streamlit run app.py", "Application locale : analyse, investigation, évaluation et scénarios."],
    ], [220, 275])
    report.h("Provenance de l'exécution documentée")
    report.p(f"La version Python utilisée pour l'évaluation est {summary['environment']['python']} et la version scikit-learn est {summary['environment']['scikit-learn']}. Les métadonnées conservent le contrat de prétraitement et les périodes d'apprentissage. Les empreintes SHA-256 permettent de vérifier qu'une comparaison porte sur les mêmes fichiers ; elles garantissent l'identité des artefacts, pas la pertinence du protocole.")
    report.note("SHA-256 du test : " + summary['provenance']['test']['sha256'])
    report.note("SHA-256 du modèle : " + summary['provenance']['model']['sha256'])
    report.h("Démonstration de sept minutes")
    report.p("Le premier temps présente le risque IAM et le flux de données. L'activité normale permet ensuite de montrer les compteurs et le verdict réellement calculé. Une séquence suspecte est chargée depuis la page des scénarios, puis une alerte est ouverte pour relier score, règles et événements. La fin compare précision, rappel, faux positifs et limites. Les boutons exécutent réellement le pipeline ; une non-détection éventuelle reste visible et peut être commentée.")
    report.p("Les vérifications couvrent le parsing, les entrées mal formées ou vides, les frontières temporelles, les caractéristiques, les règles, le chargement du modèle, les prédictions, les métriques et la séparation des labels. Le journal d'exécution des tests fournit leur statut réel. La validation de l'interface complète ces contrôles en vérifiant que les pages consomment les mêmes résultats que les scripts.")

    report.page(10, "Limites, perspectives et références", "Ce que l'expérience permet de défendre devant le jury")
    report.p("La limite principale est la distribution synthétique. Le générateur et les détecteurs sont conçus autour de dimensions communes : volume, erreurs, sensibilité, IP et horaires. La présence de normaux difficiles et de scénarios subtils rend la comparaison plus informative, mais n'élimine pas ce biais. Les métriques obtenues ne prédisent pas directement les performances sur des journaux AWS réels, où les services, rôles, organisations et usages varient davantage.")
    report.p("Les règles ignorent les séquences qui franchissent une frontière de fenêtre. Le modèle global ne personnalise pas les habitudes d'un utilisateur et ne représente ni les relations entre identités et ressources ni le contenu sémantique d'une politique IAM. Les horaires UTC sont une convention fixe. Une compromission discrète peut conserver des compteurs ordinaires ; une intervention légitime inhabituelle peut produire un score élevé. Ces deux situations expliquent pourquoi l'investigation humaine reste nécessaire.")
    report.h("Améliorations mesurables")
    report.p("Une suite raisonnable consisterait à évaluer le pipeline sur des journaux réels anonymisés et autorisés, puis à séparer les usages par rôle métier. Des fenêtres glissantes ou un état séquentiel pourraient relier des actions éloignées d'une frontière. Il faudrait aussi suivre la dérive de la distribution normale, documenter les changements de seuil et garder un jeu d'évaluation indépendant. Chaque amélioration devrait être comparée à la baseline avec les mêmes unités et des coûts d'alerte explicites.")
    report.h("Conclusion expérimentale")
    report.p("CloudTrail Sentinel fournit une chaîne complète et reproductible de détection IAM. La baseline exprime des motifs connus avec des preuves simples ; Isolation Forest apporte un jugement statistique sur la population normale. Leurs différences et leurs erreurs sont calculées sur un test séparé. La contribution du projet est autant la traçabilité de cette comparaison que son score final : l'analyste peut revenir du verdict aux observations et reconnaître la portée limitée d'une alerte.")
    report.h("Bibliographie primaire")
    references = [
        ("AWS - Contenu des enregistrements CloudTrail", "https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-record-contents.html"),
        ("AWS - Élément userIdentity", "https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-user-identity.html"),
        ("scikit-learn 1.6 - IsolationForest", "https://scikit-learn.org/1.6/modules/generated/sklearn.ensemble.IsolationForest.html"),
        ("scikit-learn 1.6 - Évaluation des modèles", "https://scikit-learn.org/1.6/modules/model_evaluation.html"),
    ]
    for index, (label, url) in enumerate(references, 1):
        report.story.append(Paragraph(f'{index}. <link href="{escape(url)}" color="#087F83">{escape(label)}</link>', report.small))
        report.markdown.append(f"{index}. [{label}]({url})\n")
    report.note("Documentation de référence consultée pour le format AWS et l'interprétation du modèle. Les mesures numériques proviennent exclusivement des artefacts locaux de l'expérience.")

    output = Path(output)
    output.parent.mkdir(parents=True, exist_ok=True)
    document = SimpleDocTemplate(
        str(output), pagesize=A4, leftMargin=50, rightMargin=50,
        topMargin=58, bottomMargin=51, title="CloudTrail Sentinel - Rapport expérimental",
        author="Projet académique EMSI", subject="Détection d'anomalies IAM avec règles et Isolation Forest",
        pageCompression=1,
    )
    document.build(report.story, onFirstPage=report.footer, onLaterPages=report.footer)
    count = len(PdfReader(str(output)).pages)
    if count != 10:
        raise RuntimeError(f"Le rapport doit contenir 10 pages, rendu actuel : {count}. Ajuster la mise en page.")
    source = ROOT / "reports/rapport_experimental.md"
    source.write_text("\n".join(report.markdown), encoding="utf-8")
    print(json.dumps({"pdf": str(output.resolve()), "pages": count, "source": str(source)}, ensure_ascii=False, indent=2))
    return output


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=ROOT / "output/pdf/rapport_cloudtrail_sentinel.pdf")
    args = parser.parse_args()
    build_report(args.output)


if __name__ == "__main__":
    main()
