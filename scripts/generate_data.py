"""Génère les logs synthétiques et la vérité terrain séparée."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from src.data_generator import generate_all


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seed", type=int, default=42, help="Graine de reproductibilité (42 par défaut).")
    parser.add_argument("--output-dir", type=Path, default=ROOT / "data", help="Dossier des JSON et sidecars.")
    args = parser.parse_args()
    manifest = generate_all(args.output_dir, args.seed)
    print(json.dumps(manifest, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
