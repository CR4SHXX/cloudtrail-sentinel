"""Répertoires temporaires locaux avant les imports de Streamlit AppTest.

Le Temp Windows du sandbox peut autoriser la création sans permettre le
nettoyage des TemporaryDirectory. Ce réglage concerne uniquement le processus
pytest et conserve tous ses fichiers temporaires dans le workspace autorisé.
"""
import os
from pathlib import Path
import tempfile

TEST_RUNTIME_DIR = Path(__file__).resolve().parents[1] / "tmp" / f"test-runtime-{os.getpid()}"
TEST_RUNTIME_DIR.mkdir(parents=True, exist_ok=True)
os.environ["TEMP"] = str(TEST_RUNTIME_DIR)
os.environ["TMP"] = str(TEST_RUNTIME_DIR)
tempfile.tempdir = str(TEST_RUNTIME_DIR)
