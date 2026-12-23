import csv
import os
import shutil
import sys
import tempfile

import numpy as np

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import config
from backend.app import create_app
from fl_engine.dataset import prepare_federated_data


CICIOT2023_COLS = [
    "flow_duration", "Header_Length", "Protocol Type", "Duration", "Rate", "Srate", "Drate",
    "fin_flag_number", "syn_flag_number", "rst_flag_number", "psh_flag_number", "ack_flag_number",
    "ece_flag_number", "cwr_flag_number", "ack_count", "syn_count", "fin_count", "urg_count",
    "rst_count", "HTTP", "HTTPS", "DNS", "Telnet", "SMTP", "SSH", "IRC", "TCP", "UDP", "DHCP",
    "ARP", "ICMP", "IPv", "LLC", "Tot sum", "Min", "Max", "AVG", "Std", "Tot size", "IAT",
    "Number", "Magnitue", "Radius", "Covariance", "Variance", "Weight", "label",
]


def _write_sample_ciciot2023_csv(csv_path: str, rows_per_label: int = 300) -> None:
    rng = np.random.default_rng(7)
    labels = [
        ("BenignTraffic", 0.2),
        ("Backdoor_Malware", 3.5),
        ("Mirai-greeth_flood", 2.1),
        ("DDoS-SYN_Flood", 5.2),
        ("Recon-PortScan", 1.1),
    ]
    with open(csv_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(CICIOT2023_COLS)
        for lbl, shift in labels:
            for _ in range(rows_per_label):
                feats = np.abs(rng.normal(loc=shift, scale=0.5, size=46)).tolist()
                writer.writerow(feats + [lbl])


def main():
    tmp_dir = tempfile.mkdtemp(prefix="ciciot_test_")
    orig_data_dir = config.DATA_DIR
    orig_models_dir = config.MODELS_DIR
    orig_db_name = config.MONGO_DB_NAME
    orig_art_path = config.CONTRACT_ARTIFACTS_PATH
    try:
        print("[1/4] Creating sample 46-feature CICIoT2023 CSV and testing loader...")
        csv_path = os.path.join(tmp_dir, "part-00000-test.csv")
        _write_sample_ciciot2023_csv(csv_path)
        config.DATA_DIR = tmp_dir
        config.MODELS_DIR = os.path.join(tmp_dir, "models")
        config.MONGO_DB_NAME = "iot_fl_test_ciciot"
        config.CONTRACT_ARTIFACTS_PATH = os.path.join(tmp_dir, "ModelRegistry.json")

        data = prepare_federated_data(num_clients=5)
        print(f"  -> Loaded source: {data['source']} | Features: {data['num_features']} | Samples: {data['num_samples']}")
        assert str(data["source"]).startswith("csv:")
        assert data["num_features"] == 46, f"Expected 46 CICIoT2023 features, got {data['num_features']}"
        assert "Magnitue" in data["feature_names"]

        print("[2/4] Bootstrapping Flask + Blockchain + IPFS + MongoDB with 46-feature CICIoT2023 CSV...")
        app = create_app(bootstrap_fl=False)
        client = app.test_client()
        r_reload = client.post("/api/dataset/reload")
        assert r_reload.status_code == 200, r_reload.data
        reload_json = r_reload.get_json()
        print("  -> Reload + Round 1 summary:", reload_json["round_summary"])
        assert reload_json["setup"]["num_features"] == 46
        assert reload_json["round_summary"]["accepted_count"] == 5

        r_round2 = client.post("/api/fl/run-round", json={})
        assert r_round2.status_code == 200, r_round2.data
        r2_summary = r_round2.get_json()["round_summary"]
        print("  -> Round 2 summary:", r2_summary)
        assert r2_summary["accepted_count"] == 5

        r_round3 = client.post("/api/fl/run-round", json={})
        assert r_round3.status_code == 200, r_round3.data
        r3_summary = r_round3.get_json()["round_summary"]
        print("  -> Round 3 summary:", r3_summary)
        assert r3_summary["accepted_count"] == 5
        assert r3_summary["global_accuracy"] > reload_json["round_summary"]["global_accuracy"]
        assert r3_summary["global_accuracy"] >= 65.0

        print("[3/4] Registering physical device pi_camera_01 and testing /api/ingest...")
        r_reg = client.post(
            "/api/devices/register",
            json={
                "device_id": "pi_camera_01",
                "device_type": "Physical Raspberry Pi Camera",
                "location": "Front Corridor",
                "ip_address": "192.168.1.45",
            },
        )
        assert r_reg.status_code == 200, r_reg.data
        reg_dev = r_reg.get_json()["device"]
        assert reg_dev["is_physical"] is True
        print(f"  -> Physical device registered: {reg_dev['device_id']} | Eth: {reg_dev['eth_address']}")

        # Test lightweight telemetry ingestion
        r_ing1 = client.post(
            "/api/ingest",
            json={
                "device_id": "pi_camera_01",
                "features": {
                    "bytes_sent": 600000.0,
                    "bytes_recv": 400.0,
                    "packet_count": 400.0,
                    "duration_sec": 2.0,
                    "psh_flag": 1.0,
                    "ack_flag": 1.0,
                },
            },
        )
        assert r_ing1.status_code == 200, r_ing1.data
        print("  -> Lightweight telemetry classified:", r_ing1.get_json()["event"]["threat_type"])

        # Test auto-registration + CICIoT2023 dict ingestion for new physical device
        r_ing2 = client.post(
            "/api/ingest",
            json={
                "device_id": "esp32_lock_77",
                "device_type": "Physical ESP32 Lock",
                "features": {col: 3.5 for col in CICIOT2023_COLS[:-1]},
            },
        )
        assert r_ing2.status_code == 200, r_ing2.data
        ev2 = r_ing2.get_json()["event"]
        print(f"  -> Auto-registered esp32_lock_77 classified: {ev2['threat_type']} (confidence={ev2['confidence']}%)")

        print("[4/4] Checking /api/status and /api/dataset/info...")
        st = client.get("/api/status").get_json()
        ds_info = client.get("/api/dataset/info").get_json()
        assert st["dataset"]["is_real_csv"] is True
        assert st["dataset"]["num_features"] == 46
        assert st["physical_devices"] >= 2
        assert ds_info["num_features"] == 46
        print(f"  -> Status OK: physical_devices={st['physical_devices']}, dataset={st['dataset']}")
        print("CICIOT2023 + PHYSICAL DEVICE TEST PASSED SUCCESSFULLY!")
    finally:
        config.DATA_DIR = orig_data_dir
        config.MODELS_DIR = orig_models_dir
        config.MONGO_DB_NAME = orig_db_name
        config.CONTRACT_ARTIFACTS_PATH = orig_art_path
        shutil.rmtree(tmp_dir, ignore_errors=True)


if __name__ == "__main__":
    main()
