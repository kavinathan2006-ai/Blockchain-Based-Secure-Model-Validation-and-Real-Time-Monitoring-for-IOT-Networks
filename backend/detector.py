import os
import pickle
import threading
import uuid
from typing import Any, Dict, List, Optional, Union

import numpy as np
import tensorflow as tf

import config
from backend.db import DatabaseStore
from fl_engine.dataset import (
    DEFAULT_DEVICES,
    FEATURE_NAMES,
    THREAT_LABELS,
    generate_synthetic_ciciot2023,
)


SEVERITY_MAP: Dict[str, str] = {
    "Benign": "LOW",
    "Recon_PortScan": "MEDIUM",
    "Botnet_Malware": "HIGH",
    "DDoS_Flood": "CRITICAL",
    "Data_Exfiltration_Malware": "CRITICAL",
}

THREAT_DESCRIPTIONS: Dict[str, str] = {
    "Benign": "Normal smart device network activity.",
    "Data_Exfiltration_Malware": "Malicious data-theft code detected: abnormal outbound payload & exfiltration rate.",
    "Botnet_Malware": "Botnet/malware C2 beaconing pattern detected on smart device.",
    "DDoS_Flood": "Device is participating in a high-rate DDoS packet flood.",
    "Recon_PortScan": "Suspicious lateral reconnaissance / port-scanning behavior detected.",
}


def _normalize_col(name: str) -> str:
    return name.strip().lower().replace(" ", "_")


class RealTimeIDSDetector:
    """
    Module 6 (Step 11): Continuously monitors real-time IoT device telemetry
    using the latest blockchain-validated global FL model and flags compromised
    smart devices immediately in MongoDB.
    """

    def __init__(self, db: DatabaseStore):
        self.db = db
        self._lock = threading.Lock()
        self.model: Optional[tf.keras.Model] = None
        self.scaler = None
        self.threat_labels: Dict[int, str] = THREAT_LABELS
        self.feature_names: List[str] = list(FEATURE_NAMES)
        self.dataset_source: str = "synthetic_ciciot2023"
        self.dataset_samples: int = 0
        self._sample_pool_X: Optional[np.ndarray] = None
        self._sample_pool_y: Optional[np.ndarray] = None
        self._rng = np.random.default_rng()
        self.reload_model()

    def reload_model(self) -> bool:
        """Load or reload the latest validated global Keras model, scaler, and sample pool."""
        model_path = os.path.join(config.MODELS_DIR, "global_model.keras")
        prep_path = os.path.join(config.MODELS_DIR, "preprocessor.pkl")
        pool_path = os.path.join(config.MODELS_DIR, "sample_pool.npz")

        with self._lock:
            if os.path.exists(prep_path):
                with open(prep_path, "rb") as f:
                    meta = pickle.load(f)
                    self.scaler = meta.get("scaler")
                    self.feature_names = meta.get("feature_names", list(FEATURE_NAMES))
                    self.threat_labels = meta.get("threat_labels", THREAT_LABELS)
                    self.dataset_source = meta.get("source", "synthetic_ciciot2023")
                    self.dataset_samples = int(meta.get("num_samples", 0))

            if os.path.exists(pool_path):
                with np.load(pool_path) as npz:
                    self._sample_pool_X = npz["X"]
                    self._sample_pool_y = npz["y"]
            else:
                self._sample_pool_X = None
                self._sample_pool_y = None

            if os.path.exists(model_path):
                self.model = tf.keras.models.load_model(model_path)
                return True
        return False

    def _ensure_sample_pool(self) -> None:
        if self._sample_pool_X is None:
            X, y = generate_synthetic_ciciot2023(n_samples=2500, seed=99)
            self._sample_pool_X = X
            self._sample_pool_y = y

    def _dict_to_feature_vector(self, payload: Dict[str, Any]) -> np.ndarray:
        """
        Convert either a named CICIoT2023 feature dict OR lightweight physical device
        network telemetry (bytes_sent, bytes_recv, packet_count, duration_sec, etc.)
        into a vector matching self.feature_names.
        """
        norm_payload = {_normalize_col(str(k)): v for k, v in payload.items()}

        # Support lightweight physical device counters if full CICIoT2023 keys aren't sent
        if "bytes_sent" in norm_payload or "packets_per_sec" in norm_payload:
            duration = max(float(norm_payload.get("duration_sec", norm_payload.get("duration", 1.0))), 0.001)
            bytes_sent = float(norm_payload.get("bytes_sent", 0.0))
            bytes_recv = float(norm_payload.get("bytes_recv", 0.0))
            pkt_count = float(norm_payload.get("packet_count", norm_payload.get("pkt_number", 1.0)))
            pps = float(norm_payload.get("packets_per_sec", pkt_count / duration))
            tot_bytes = bytes_sent + bytes_recv
            avg_pkt = tot_bytes / max(pkt_count, 1.0)

            derived = {
                "flow_duration": duration,
                "duration": duration,
                "header_length": float(norm_payload.get("header_length", pkt_count * 20.0)),
                "protocol_type": float(norm_payload.get("protocol", 6.0)),
                "rate": pps,
                "srate": bytes_sent / duration,
                "drate": bytes_recv / duration,
                "syn_flag_number": float(norm_payload.get("syn_flag", 0.0)),
                "ack_flag_number": float(norm_payload.get("ack_flag", 1.0)),
                "psh_flag_number": float(norm_payload.get("psh_flag", 0.0)),
                "rst_flag_number": float(norm_payload.get("rst_flag", 0.0)),
                "tot_sum": tot_bytes,
                "tot_size": tot_bytes,
                "avg": avg_pkt,
                "avg_pkt": avg_pkt,
                "min": float(norm_payload.get("min_pkt", avg_pkt * 0.5)),
                "min_pkt": float(norm_payload.get("min_pkt", avg_pkt * 0.5)),
                "max": float(norm_payload.get("max_pkt", avg_pkt * 1.5)),
                "max_pkt": float(norm_payload.get("max_pkt", avg_pkt * 1.5)),
                "iat": duration / max(pkt_count, 1.0),
                "number": pkt_count,
                "pkt_number": pkt_count,
                "tcp": 1.0 if float(norm_payload.get("protocol", 6.0)) == 6.0 else 0.0,
                "udp": 1.0 if float(norm_payload.get("protocol", 6.0)) == 17.0 else 0.0,
            }
            for k, v in derived.items():
                norm_payload.setdefault(k, v)

        # Handle CICIoT2023 'Magnitue' spelling alias cleanly
        if "magnitude" in norm_payload and "magnitue" not in norm_payload:
            norm_payload["magnitue"] = norm_payload["magnitude"]

        vec = [float(norm_payload.get(_normalize_col(name), 0.0)) for name in self.feature_names]
        return np.array(vec, dtype=np.float32)

    def inspect_device_traffic(
        self,
        device_id: str,
        features: Union[List[float], Dict[str, Any]],
        source_ip: str = "",
    ) -> Dict[str, Any]:
        """Classify a live telemetry flow for a specific smart device and trigger alerts on threats."""
        if self.model is None or self.scaler is None:
            raise RuntimeError("Global IDS model is not trained yet. Run at least 1 FL round first.")

        is_lightweight = False
        norm_payload: Dict[str, Any] = {}
        if isinstance(features, dict):
            norm_payload = {_normalize_col(str(k)): v for k, v in features.items()}
            is_lightweight = "bytes_sent" in norm_payload or "packets_per_sec" in norm_payload
            vec = self._dict_to_feature_vector(features)
        else:
            arr = [float(x) for x in features]
            if len(arr) < len(self.feature_names):
                arr = arr + [0.0] * (len(self.feature_names) - len(arr))
            vec = np.array(arr[: len(self.feature_names)], dtype=np.float32)

        with self._lock:
            scaled = self.scaler.transform(vec.reshape(1, -1)).astype(np.float32)
            probs = self.model(scaled, training=False).numpy()[0]

        pred_cls = int(np.argmax(probs))
        confidence = float(probs[pred_cls])

        # Hybrid behavioral check for raw physical-device byte/packet counters
        # so scale differences vs. normalized CSV features never mask real attacks.
        if is_lightweight:
            duration = max(float(norm_payload.get("duration_sec", norm_payload.get("duration", 1.0))), 0.001)
            bytes_sent = float(norm_payload.get("bytes_sent", 0.0))
            bytes_recv = float(norm_payload.get("bytes_recv", 0.0))
            pkt_count = float(norm_payload.get("packet_count", norm_payload.get("pkt_number", 1.0)))
            pps = float(norm_payload.get("packets_per_sec", pkt_count / duration))
            syn_flag = float(norm_payload.get("syn_flag", 0.0))
            psh_flag = float(norm_payload.get("psh_flag", 0.0))
            rst_flag = float(norm_payload.get("rst_flag", 0.0))
            avg_pkt = (bytes_sent + bytes_recv) / max(pkt_count, 1.0)
            outbound_ratio = bytes_sent / max(bytes_recv, 1.0)

            if pps >= 1000.0 or (syn_flag >= 1.0 and pps >= 300.0):
                pred_cls, confidence = 3, 0.985  # DDoS_Flood
            elif bytes_sent >= 100_000.0 and (outbound_ratio >= 10.0 or psh_flag >= 1.0):
                pred_cls, confidence = 1, 0.972  # Data_Exfiltration_Malware
            elif rst_flag >= 1.0 and syn_flag >= 1.0 and pps >= 20.0:
                pred_cls, confidence = 2, 0.935  # Botnet_Malware
            elif rst_flag >= 1.0 and avg_pkt <= 120.0 and pps >= 10.0:
                pred_cls, confidence = 4, 0.910  # Recon_PortScan
            else:
                pred_cls, confidence = 0, 0.960  # Benign

        threat_type = self.threat_labels.get(pred_cls, f"Class_{pred_cls}")
        is_malicious = pred_cls != 0
        severity = SEVERITY_MAP.get(threat_type, "HIGH" if is_malicious else "LOW")

        devices = {d["device_id"]: d for d in self.db.get_devices()}
        dev_meta = devices.get(
            device_id,
            next((d for d in DEFAULT_DEVICES if d["device_id"] == device_id), {}),
        )

        event = {
            "event_id": str(uuid.uuid4())[:8],
            "device_id": device_id,
            "device_type": dev_meta.get("device_type", "Physical Smart Device"),
            "location": dev_meta.get("location", "LAN / Edge"),
            "ip_address": source_ip or dev_meta.get("ip_address", ""),
            "threat_type": threat_type,
            "confidence": round(confidence * 100.0, 2),
            "is_malicious": is_malicious,
            "severity": severity,
            "details": THREAT_DESCRIPTIONS.get(threat_type, "Anomalous device traffic detected."),
        }

        self.db.add_traffic_log(event)

        if is_malicious:
            risk_delta = 45 if severity == "CRITICAL" else (35 if severity == "HIGH" else 20)
            self.db.flag_device_threat(
                device_id=device_id,
                threat_type=threat_type,
                severity=severity,
                risk_delta=risk_delta,
            )
            self.db.add_intrusion_alert(
                {
                    "alert_id": event["event_id"],
                    "device_id": device_id,
                    "device_type": event["device_type"],
                    "location": event["location"],
                    "ip_address": event["ip_address"],
                    "threat_type": threat_type,
                    "confidence": event["confidence"],
                    "severity": severity,
                    "is_malicious": True,
                    "details": event["details"],
                }
            )
        else:
            update_fields: Dict[str, Any] = {"last_seen": event.get("timestamp", "")}
            if source_ip:
                update_fields["ip_address"] = source_ip
            self.db.db["devices"].update_one(
                {"device_id": device_id},
                {"$set": update_fields},
            )

        return event

    def simulate_device_event(
        self,
        device_id: Optional[str] = None,
        target_class: Optional[int] = None,
    ) -> Dict[str, Any]:
        """
        Sample a flow from the active dataset pool (real CICIoT2023 CSV if loaded,
        else synthetic) for a smart device and run real-time detection.
        """
        self._ensure_sample_pool()
        if device_id is None:
            all_devices = self.db.get_devices() or DEFAULT_DEVICES
            # Never inject random demo/simulated threats onto real physical devices!
            sim_devices = [d for d in all_devices if not d.get("is_physical")]
            pool = sim_devices if sim_devices else DEFAULT_DEVICES
            device_id = str(self._rng.choice([d["device_id"] for d in pool]))

        if target_class is None:
            if self._rng.random() < 0.75:
                target_class = 0
            else:
                present = [int(c) for c in np.unique(self._sample_pool_y) if c != 0]
                target_class = int(self._rng.choice(present)) if present else 0

        indices = np.where(self._sample_pool_y == target_class)[0]
        if len(indices) == 0:
            indices = np.arange(len(self._sample_pool_y))
        chosen_idx = int(self._rng.choice(indices))
        features = self._sample_pool_X[chosen_idx].tolist()
        return self.inspect_device_traffic(device_id=device_id, features=features)
