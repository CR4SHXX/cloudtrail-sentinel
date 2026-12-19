"""Interface HTML locale : même pipeline et mêmes prédictions que Streamlit."""
from __future__ import annotations

import argparse
from collections import OrderedDict
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import socket
from pathlib import Path, PureWindowsPath
import threading
from urllib.parse import parse_qs, urlsplit
from uuid import uuid4
import webbrowser

from src.anomaly_detector import AnomalyDetector
from src.audit import log_analysis
from src.config import DATA_DIR, MODEL_PATH, ROOT, get_settings
from src.evaluation import evaluate_independent_test
from src.data_generator import mixed_demo
from src.pipeline import analyze, csv_bytes

MAX_UPLOAD_BYTES = 10 * 1024 * 1024
WEB_DIR = ROOT / "web"
DEMO_FILES = {key: f"demo_{key}.json" for key in ("normal", "a", "b", "c")}
DEMO_FILES["test"] = "test.json"


def records(frame):
    return json.loads(frame.to_json(orient="records", date_format="iso", date_unit="s", force_ascii=False))


class SentinelService:
    """Calculs réels et exports associés à un identifiant d'analyse immuable."""

    def __init__(self):
        self._model = None
        self._model_stamp = None
        self._demo_seed = 42
        self._analyses = OrderedDict()
        self._lock = threading.RLock()

    def status(self):
        return {"ready": MODEL_PATH.is_file() and all((DATA_DIR / f).is_file() for f in DEMO_FILES.values()),
                "window_minutes": get_settings().window_minutes}

    def _detector(self):
        stamp = (MODEL_PATH.stat().st_mtime_ns, MODEL_PATH.stat().st_size)
        if self._model is None or stamp != self._model_stamp:
            self._model = AnomalyDetector.load(MODEL_PATH)
            self._model_stamp = stamp
        self._model.assert_compatible(get_settings())
        return self._model

    def analyze_source(self, payload, name, *, source="import"):
        if not isinstance(name, str) or not name.strip():
            raise ValueError("Nom de fichier invalide.")
        if isinstance(payload, bytes) and len(payload) > MAX_UPLOAD_BYTES:
            raise ValueError("Fichier trop volumineux (10 Mio).")
        name = PureWindowsPath(name.replace("\r", "").replace("\n", "")).name[:200]
        with self._lock:
            settings = get_settings()
            detector = self._detector()
            result = analyze(payload, detector, settings)
            analysis_id = log_analysis(result, source, settings.rules.model_dump())
            dto = {
                "analysis_id": analysis_id, "source": name, "window_minutes": settings.window_minutes,
                "summary": {"events": len(result.events), "identities": int(result.events.identity.nunique()),
                            "anomalies": int(result.results.any_anomaly.sum()), "alerts": len(result.alerts),
                            "imported_events": result.imported_count},
                "results": records(result.results), "events": records(result.events), "alerts": records(result.alerts),
                "normal_feature_medians": detector.metadata["normal_feature_medians"],
            }
            self._analyses[analysis_id] = result
            while len(self._analyses) > 4:
                self._analyses.popitem(last=False)
            return dto

    def demo(self, dataset):
        if dataset == "mixed":
            with self._lock:
                return self.analyze_source(mixed_demo(self._demo_seed), f"demo_mixte_{self._demo_seed}.json", source="mixed")
        if not isinstance(dataset, str) or dataset not in DEMO_FILES:
            raise ValueError("Dataset inconnu.")
        name = DEMO_FILES[dataset]
        return self.analyze_source((DATA_DIR / name).read_bytes(), name, source=dataset)

    def evaluate(self):
        with self._lock:
            settings = get_settings()
            analysis, evaluation, _ = evaluate_independent_test(
                DATA_DIR / "test.json", DATA_DIR / "test.labels.json", self._detector(), settings)
            analysis_id = log_analysis(analysis, "evaluation", settings.rules.model_dump(), metrics=evaluation.metrics)
            return {"analysis_id": analysis_id, "metrics": records(evaluation.metrics), "delays": records(evaluation.delays),
                    "errors": records(evaluation.errors)}

    def export(self, kind, analysis_id, window_id=None):
        with self._lock:
            if kind not in ("results", "alerts", "events"):
                raise KeyError("Export inconnu.")
            if analysis_id not in self._analyses:
                raise KeyError("Analyse absente ou expirée.")
            result = self._analyses[analysis_id]
            frame = getattr(result, kind)
            if window_id is not None:
                if kind != "events":
                    raise ValueError("Filtre de fenêtre réservé aux événements.")
                selected = result.results[result.results.window_id.eq(window_id)]
                if selected.empty:
                    raise KeyError("Fenêtre inconnue.")
                frame = result.events[result.events.event_id.isin(selected.iloc[0].event_ids)]
            return csv_bytes(frame)

    def generate(self):
        with self._lock:
            seed = uuid4().int % 1_000_000_000
            if seed == self._demo_seed:
                seed += 1
            result = self.analyze_source(mixed_demo(seed), f"demo_mixte_{seed}.json", source="generate")
            self._demo_seed = seed
            return result

    def prepare(self):
        from scripts.train_model import train_model
        with self._lock:
            train_model()
            self._model = None
            self._model_stamp = None
            return self.status()


class SentinelHandler(BaseHTTPRequestHandler):
    server_version = "CloudTrailSentinel"

    def setup(self):
        super().setup()
        self.connection.settimeout(15)

    def log_message(self, format, *args):
        # Aucun contenu des événements importés dans les logs HTTP.
        pass

    def _send(self, status, content, content_type="application/json; charset=utf-8", filename=None):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(content)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; base-uri 'none'; object-src 'none'; frame-ancestors 'none'")
        if filename:
            self.send_header("Content-Disposition", f'attachment; filename="{filename}"')
        self.end_headers()
        self.wfile.write(content)

    def _json(self, status, value):
        self._send(status, json.dumps(value, ensure_ascii=False, allow_nan=False).encode("utf-8"))

    def _local_request(self):
        port = self.server.server_port
        hosts = {f"127.0.0.1:{port}", f"localhost:{port}"}
        origin = self.headers.get("Origin")
        if self.headers.get("Host", "").lower() not in hosts:
            self._json(403, {"error": "Hôte refusé."})
            return False
        if origin is not None and origin not in {f"http://{host}" for host in hosts}:
            self._json(403, {"error": "Origine refusée."})
            return False
        return True

    def _handle(self, callback):
        if not self._local_request():
            return
        try:
            callback()
        except FileNotFoundError:
            self._json(409, {"error": "Données ou modèle absents."})
        except KeyError as exc:
            self._json(404, {"error": str(exc).strip("'")})
        except (ValueError, TypeError, UnicodeError) as exc:
            self._json(400, {"error": str(exc)})
        except OSError:
            self._json(500, {"error": "Erreur de lecture ou d'écriture."})
        except Exception:
            self._json(500, {"error": "Erreur de calcul."})

    def do_GET(self):
        self._handle(self._get)

    def _get(self):
        url = urlsplit(self.path)
        service = self.server.service
        assets = {"/": ("index.html", "text/html; charset=utf-8"),
                  "/index.html": ("index.html", "text/html; charset=utf-8"),
                  "/style.css": ("style.css", "text/css; charset=utf-8"),
                  "/app.js": ("app.js", "text/javascript; charset=utf-8")}
        if url.path in assets:
            file, content_type = assets[url.path]
            self._send(200, (WEB_DIR / file).read_bytes(), content_type)
        elif url.path == "/favicon.ico":
            self._send(204, b"", "image/x-icon")
        elif url.path == "/api/status":
            self._json(200, service.status())
        elif url.path == "/api/analysis":
            self._json(200, service.demo("mixed"))
        elif url.path == "/api/evaluation":
            self._json(200, service.evaluate())
        elif url.path.startswith("/api/export/"):
            kind = url.path.removeprefix("/api/export/")
            query = parse_qs(url.query)
            payload = service.export(kind, query.get("id", [""])[0], query.get("window_id", [None])[0])
            self._send(200, payload, "text/csv; charset=utf-8", f"sentinel_{kind}.csv")
        else:
            self._json(404, {"error": "Page inconnue."})

    def do_POST(self):
        self._handle(self._post)

    def _post(self):
        url = urlsplit(self.path)
        if url.path not in ("/api/demo", "/api/analyze", "/api/generate", "/api/prepare"):
            self._json(404, {"error": "Page inconnue."})
            return
        length = self.headers.get("Content-Length", "")
        if not length.isdigit():
            self._json(411, {"error": "Content-Length requis."})
            return
        length = int(length)
        if length > MAX_UPLOAD_BYTES:
            self._json(413, {"error": "Fichier trop volumineux (10 Mio)."})
            return
        if self.headers.get("Content-Type", "").split(";", 1)[0].lower() != "application/json":
            self._json(415, {"error": "Format JSON requis."})
            return
        payload = self.rfile.read(length)
        if len(payload) != length:
            raise ValueError("Fichier incomplet.")
        service = self.server.service
        if url.path == "/api/analyze":
            name = parse_qs(url.query).get("name", ["import.json"])[0]
            self._json(200, service.analyze_source(payload, name))
        else:
            value = json.loads(payload.decode("utf-8"))
            if not isinstance(value, dict):
                raise ValueError("Objet JSON requis.")
            if url.path == "/api/generate":
                self._json(200, service.generate())
            elif url.path == "/api/demo":
                self._json(200, service.demo(value.get("dataset")))
            else:
                self._json(200, service.prepare())


class SentinelServer(HTTPServer):
    # Sous Windows, SO_REUSEADDR peut répartir les requêtes entre deux serveurs.
    allow_reuse_address = not hasattr(socket, "SO_EXCLUSIVEADDRUSE")

    def server_bind(self):
        if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        super().server_bind()


def create_server(port=8000, service=None):
    server = SentinelServer(("127.0.0.1", port), SentinelHandler)
    server.service = service if service is not None else SentinelService()
    return server


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=8000)
    parser.add_argument("--open", action="store_true", help="Ouvrir le navigateur local.")
    args = parser.parse_args()
    if not 1 <= args.port <= 65535:
        parser.error("Port entre 1 et 65535 requis.")
    try:
        server = create_server(args.port)
    except OSError as exc:
        parser.exit(1, f"Serveur indisponible sur le port {args.port} : {exc}\n")
    url = f"http://127.0.0.1:{server.server_port}"
    print(f"CloudTrail Sentinel : {url}", flush=True)
    if args.open:
        webbrowser.open(url)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
