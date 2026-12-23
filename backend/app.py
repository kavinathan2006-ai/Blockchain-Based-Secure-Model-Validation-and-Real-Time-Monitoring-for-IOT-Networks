import base64
import os
import socket
import threading
import time
from typing import Optional

from flask import Flask, jsonify, request, send_from_directory
from flask_cors import CORS
from werkzeug.utils import secure_filename

import config
from backend.db import DatabaseStore
from backend.detector import RealTimeIDSDetector
from fl_engine.orchestrator import FLOrchestrator


FRONTEND_DIR = os.path.join(config.BASE_DIR, "frontend")


def _get_lan_ip() -> str:
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        return "127.0.0.1"


def create_app(bootstrap_fl: bool = False) -> Flask:
    app = Flask(__name__, static_folder=FRONTEND_DIR, static_url_path="/static")
    CORS(app)

    db = DatabaseStore()
    orchestrator = FLOrchestrator(db)
    detector = RealTimeIDSDetector(db)

    monitor_state = {"running": False, "thread": None}

    if bootstrap_fl:
        import json as _json
        needs_fresh = True
        if os.path.exists(config.CONTRACT_ARTIFACTS_PATH):
            try:
                with open(config.CONTRACT_ARTIFACTS_PATH, "r", encoding="utf-8") as _f:
                    _art = _json.load(_f)
                from web3 import Web3 as _Web3
                _w3 = _Web3(_Web3.HTTPProvider(config.GANACHE_RPC_URL))
                if _art.get("address") and _w3.is_connected() and _w3.eth.get_code(_art["address"]):
                    needs_fresh = False
            except Exception:
                needs_fresh = True
        orchestrator.setup(reset_db=needs_fresh)
        if orchestrator.current_round == 0:
            orchestrator.run_round()
        detector.reload_model()

    @app.route("/")
    def index():
        return send_from_directory(FRONTEND_DIR, "index.html")

    @app.route("/mobile")
    def mobile_page():
        return send_from_directory(FRONTEND_DIR, "mobile.html")

    @app.route("/agent.py")
    def download_agent():
        return send_from_directory(config.BASE_DIR, "physical_device_agent.py", as_attachment=True)

    @app.route("/api/status", methods=["GET"])
    def api_status():
        devices = db.get_devices()
        rounds = db.get_fl_rounds()
        alerts = db.get_intrusion_alerts(limit=200)
        latest_round = rounds[-1] if rounds else {}
        compromised = [d for d in devices if d.get("status") in ("COMPROMISED", "SUSPICIOUS")]
        physical_count = sum(1 for d in devices if d.get("is_physical"))

        bc_ok = False
        contract_addr = ""
        try:
            if orchestrator.bc is not None:
                bc_ok = orchestrator.bc.w3.is_connected()
                contract_addr = orchestrator.bc.contract_address or ""
        except Exception:
            bc_ok = False

        ipfs_ok = False
        try:
            if orchestrator.ipfs is not None:
                ipfs_ok = orchestrator.ipfs.is_alive()
        except Exception:
            ipfs_ok = False

        return jsonify(
            {
                "services": {
                    "mongodb": True,
                    "blockchain": bc_ok,
                    "ipfs": ipfs_ok,
                    "model_ready": detector.model is not None,
                    "live_monitoring": monitor_state["running"],
                },
                "contract_address": contract_addr,
                "lan_url": f"http://{_get_lan_ip()}:{config.FLASK_PORT}",
                "dataset": {
                    "source": detector.dataset_source,
                    "is_real_csv": str(detector.dataset_source).startswith("csv:"),
                    "num_features": len(detector.feature_names),
                    "num_samples": detector.dataset_samples,
                },
                "total_devices": len(devices),
                "physical_devices": physical_count,
                "compromised_devices": len(compromised),
                "verified_keys_count": sum(1 for d in devices if d.get("public_key_pem")),
                "total_rounds": len(rounds),
                "latest_accuracy": latest_round.get("global_accuracy", 0.0),
                "latest_f1": latest_round.get("global_f1", 0.0),
                "total_alerts": len(alerts),
            }
        )

    @app.route("/api/dataset/info", methods=["GET"])
    def api_dataset_info():
        csv_files = []
        if os.path.exists(config.DATA_DIR):
            csv_files = sorted(
                f for f in os.listdir(config.DATA_DIR) if f.lower().endswith(".csv")
            )
        return jsonify(
            {
                "source": detector.dataset_source,
                "is_real_csv": str(detector.dataset_source).startswith("csv:"),
                "num_features": len(detector.feature_names),
                "feature_names": detector.feature_names,
                "num_samples": detector.dataset_samples,
                "data_dir": config.DATA_DIR,
                "csv_files": csv_files,
            }
        )

    @app.route("/api/dataset/upload", methods=["POST"])
    def api_dataset_upload():
        if "file" not in request.files:
            return jsonify({"error": "No file uploaded"}), 400
        uploaded = request.files["file"]
        filename = secure_filename(uploaded.filename or "")
        if not filename.lower().endswith(".csv"):
            return jsonify({"error": "Please upload a .csv file"}), 400
        os.makedirs(config.DATA_DIR, exist_ok=True)
        save_path = os.path.join(config.DATA_DIR, filename)
        uploaded.save(save_path)
        res = orchestrator.reload_dataset_and_retrain()
        detector.reload_model()
        return jsonify({"status": "ok", "uploaded_file": filename, **res})

    @app.route("/api/dataset/reload", methods=["POST"])
    def api_dataset_reload():
        res = orchestrator.reload_dataset_and_retrain()
        detector.reload_model()
        return jsonify({"status": "ok", **res})

    @app.route("/api/devices", methods=["GET"])
    def api_devices():
        return jsonify({"devices": db.get_devices()})

    @app.route("/api/devices/register", methods=["POST"])
    def api_register_device():
        body = request.get_json(silent=True) or {}
        device_id = (body.get("device_id") or "").strip()
        if not device_id:
            return jsonify({"error": "device_id is required"}), 400
        device_type = (body.get("device_type") or "Physical Smart Device").strip()
        location = (body.get("location") or "LAN / Edge").strip()
        ip_address = (body.get("ip_address") or request.remote_addr or "").strip()
        public_key_pem = body.get("public_key_pem")

        reg = orchestrator.register_physical_device(
            device_id=device_id,
            device_type=device_type,
            location=location,
            ip_address=ip_address,
            public_key_pem=public_key_pem,
        )
        return jsonify({"status": "ok", "device": reg})

    @app.route("/api/devices/<device_id>", methods=["GET"])
    def api_get_device(device_id: str):
        dev = db.db["devices"].find_one({"device_id": device_id}, {"_id": 0})
        if not dev:
            return jsonify({"error": "Device not found"}), 404
        return jsonify({"device": dev})

    @app.route("/api/devices/<device_id>/fl-round", methods=["POST"])
    def api_device_fl_round(device_id: str):
        body = request.get_json(silent=True) or {}
        attack_type = body.get("attack_type", "none")
        try:
            res = orchestrator.run_device_fl_update(device_id=device_id, attack_type=attack_type)
            detector.reload_model()
            return jsonify({"status": "ok", **res})
        except (ValueError, RuntimeError) as exc:
            return jsonify({"error": str(exc)}), 400

    @app.route("/api/devices/<device_id>/clear", methods=["POST"])
    def api_clear_device(device_id: str):
        db.mark_device_healthy(device_id)
        return jsonify({"status": "ok", "device_id": device_id, "new_state": "HEALTHY"})

    @app.route("/api/rounds", methods=["GET"])
    def api_rounds():
        return jsonify({"rounds": db.get_fl_rounds()})

    @app.route("/api/updates", methods=["GET"])
    def api_updates():
        limit = int(request.args.get("limit", 50))
        return jsonify({"updates": db.get_model_updates(limit=limit)})

    @app.route("/api/alerts", methods=["GET"])
    def api_alerts():
        limit = int(request.args.get("limit", 50))
        return jsonify({"alerts": db.get_intrusion_alerts(limit=limit)})

    @app.route("/api/analytics", methods=["GET"])
    def api_analytics():
        return jsonify(
            {
                "threat_breakdown": db.get_threat_breakdown(),
                "recent_traffic": db.get_traffic_logs(limit=30),
            }
        )

    @app.route("/api/fl/setup", methods=["POST"])
    def api_fl_setup():
        body = request.get_json(silent=True) or {}
        reset_db = bool(body.get("reset", False))
        info = orchestrator.setup(reset_db=reset_db)
        return jsonify({"status": "ok", **info})

    @app.route("/api/fl/run-round", methods=["POST"])
    def api_run_round():
        body = request.get_json(silent=True) or {}
        attack_device = body.get("attack_device")
        attack_type = body.get("attack_type", "none")
        res = orchestrator.run_round(attack_device=attack_device, attack_type=attack_type)
        detector.reload_model()
        return jsonify({"status": "ok", **res})

    @app.route("/api/fl/global-model", methods=["GET"])
    def api_get_global_model():
        """Download current global FedProx weights & scaler for on-device training."""
        return jsonify({"status": "ok", **orchestrator.get_global_model_package()})

    @app.route("/api/fl/submit-external", methods=["POST"])
    def api_submit_external():
        """Receive locally trained, ECDSA-signed FedProx weights from a real physical device."""
        body = request.get_json(silent=True) or {}
        device_id = (body.get("device_id") or "").strip()
        weights_b64 = body.get("weights_b64")
        sha256_hex = body.get("sha256_hex")
        signature_hex = body.get("signature_hex")
        sample_count = int(body.get("sample_count", 200))

        if not all([device_id, weights_b64, sha256_hex, signature_hex]):
            return jsonify(
                {"error": "device_id, weights_b64, sha256_hex, and signature_hex are required"}
            ), 400

        try:
            weights_bytes = base64.b64decode(weights_b64, validate=True)
            # Validate hex encoding early so malformed requests return 400 instead of 500
            bytes.fromhex(sha256_hex)
            bytes.fromhex(signature_hex)
            res = orchestrator.process_external_update(
                device_id=device_id,
                weights_bytes=weights_bytes,
                sha256_hex=sha256_hex,
                signature_hex=signature_hex,
                sample_count=sample_count,
            )
            detector.reload_model()
            return jsonify({"status": "ok", **res})
        except (ValueError, RuntimeError, Exception) as exc:
            return jsonify({"error": str(exc)}), 400

    @app.route("/api/ingest", methods=["POST"])
    def api_ingest():
        """
        Real-time telemetry ingestion endpoint for physical smart devices.
        Auto-registers new physical devices on Ethereum + MongoDB on first packet.
        """
        body = request.get_json(silent=True) or {}
        device_id = (body.get("device_id") or "").strip()
        features = body.get("features")
        if not device_id or features is None:
            return jsonify({"error": "device_id and features are required"}), 400

        source_ip = (body.get("ip_address") or request.remote_addr or "").strip()
        existing = db.db["devices"].find_one({"device_id": device_id})
        if not existing:
            orchestrator.register_physical_device(
                device_id=device_id,
                device_type=body.get("device_type", "Physical Smart Device"),
                location=body.get("location", "LAN / Edge"),
                ip_address=source_ip,
            )

        try:
            event = detector.inspect_device_traffic(
                device_id=device_id, features=features, source_ip=source_ip
            )
            return jsonify({"status": "ok", "event": event})
        except RuntimeError as exc:
            return jsonify({"error": str(exc)}), 400

    @app.route("/api/monitor/simulate", methods=["POST"])
    def api_simulate_event():
        body = request.get_json(silent=True) or {}
        device_id: Optional[str] = body.get("device_id")
        target_class = body.get("target_class")
        if target_class is not None:
            target_class = int(target_class)
        count = max(1, min(int(body.get("count", 1)), 20))
        events = [
            detector.simulate_device_event(device_id=device_id, target_class=target_class)
            for _ in range(count)
        ]
        return jsonify({"status": "ok", "events": events})

    @app.route("/api/monitor/toggle", methods=["POST"])
    def api_toggle_monitor():
        body = request.get_json(silent=True) or {}
        desired = body.get("running")
        next_state = (not monitor_state["running"]) if desired is None else bool(desired)
        monitor_state["running"] = next_state

        if next_state and (monitor_state["thread"] is None or not monitor_state["thread"].is_alive()):
            def _stream_loop():
                while monitor_state["running"]:
                    try:
                        if detector.model is not None:
                            detector.simulate_device_event()
                    except Exception:
                        pass
                    time.sleep(2.0)

            t = threading.Thread(target=_stream_loop, daemon=True)
            monitor_state["thread"] = t
            t.start()

        return jsonify({"status": "ok", "live_monitoring": monitor_state["running"]})

    return app


if __name__ == "__main__":
    application = create_app(bootstrap_fl=True)
    application.run(host=config.FLASK_HOST, port=config.FLASK_PORT, debug=False)
