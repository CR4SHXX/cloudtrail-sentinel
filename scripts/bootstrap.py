"""Prépare tous les artefacts locaux à partir des sources, sans compte AWS."""
from src.config import DATA_DIR, MODEL_PATH, REPORTS_DIR
from src.data_generator import generate_all
from scripts.train_model import train_model


def bootstrap():
    generate_all(DATA_DIR, seed=42)
    detector = train_model()
    from scripts.evaluate import run_evaluation
    evaluation = run_evaluation(DATA_DIR / "test.json", DATA_DIR / "test.labels.json", MODEL_PATH, REPORTS_DIR)
    return detector, evaluation


if __name__ == "__main__":
    model, report = bootstrap()
    print(f"Prêt : modèle entraîné sur {model.metadata['training_windows']} fenêtres ; rapports dans {REPORTS_DIR}")
