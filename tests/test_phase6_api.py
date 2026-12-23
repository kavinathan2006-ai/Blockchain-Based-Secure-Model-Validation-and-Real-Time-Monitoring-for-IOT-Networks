import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from backend.app import create_app
from fl_engine.dataset import generate_synthetic_ciciot2023


def main():
    print("[1/4] Creating Flask app with live FL bootstrap (Ganache + IPFS + MongoDB)...")
    app = create_app(bootstrap_fl=False)
    client = app.test_client()

    r = client.post("/api/fl/setup", json={"reset": True})
    assert r.status_code == 200, r.data
    print("  -> Setup:", r.get_json())

    print("[2/4] Running Round 1 (honest) & Round 2 (poisoning attack on smart_lock_03)...")
    r1 = client.post("/api/fl/run-round", json={})
    assert r1.status_code == 200, r1.data
    print("  -> Round 1 summary:", r1.get_json()["round_summary"])

    r2 = client.post(
        "/api/fl/run-round",
        json={"attack_device": "smart_lock_03", "attack_type": "poison"},
    )
    assert r2.status_code == 200, r2.data
    print("  -> Round 2 summary:", r2.get_json()["round_summary"])

    print("[3/4] Testing real-time smart device telemetry ingestion (/api/ingest)...")
    X, y = generate_synthetic_ciciot2023(n_samples=250, seed=123)
    exfil_idx = next(i for i, lbl in enumerate(y) if lbl == 1)  # Data_Exfiltration_Malware
    benign_idx = next(i for i, lbl in enumerate(y) if lbl == 0)

    res_benign = client.post(
        "/api/ingest",
        json={"device_id": "smart_thermostat_02", "features": X[benign_idx].tolist()},
    )
    assert res_benign.status_code == 200
    ev_b = res_benign.get_json()["event"]
    print(f"  -> smart_thermostat_02 traffic: {ev_b['threat_type']} (malicious={ev_b['is_malicious']})")
    assert ev_b["is_malicious"] is False

    res_malware = client.post(
        "/api/ingest",
        json={"device_id": "smart_camera_01", "features": X[exfil_idx].tolist()},
    )
    assert res_malware.status_code == 200
    ev_m = res_malware.get_json()["event"]
    print(f"  -> smart_camera_01 traffic: {ev_m['threat_type']} (confidence={ev_m['confidence']}%, severity={ev_m['severity']})")
    assert ev_m["is_malicious"] is True and ev_m["threat_type"] == "Data_Exfiltration_Malware"

    print("[4/4] Verifying dashboard API endpoints (/api/status, /api/devices, /api/alerts, /api/analytics)...")
    status = client.get("/api/status").get_json()
    devices = {d["device_id"]: d for d in client.get("/api/devices").get_json()["devices"]}
    alerts = client.get("/api/alerts").get_json()["alerts"]
    analytics = client.get("/api/analytics").get_json()

    print(f"  -> Status: compromised_devices={status['compromised_devices']}, alerts={status['total_alerts']}, acc={status['latest_accuracy']}%")
    assert devices["smart_camera_01"]["compromised"] is True
    assert devices["smart_lock_03"]["compromised"] is True
    assert devices["smart_thermostat_02"]["compromised"] is False
    assert len(alerts) >= 2
    assert "Data_Exfiltration_Malware" in analytics["threat_breakdown"]
    print("PHASE 6 TEST PASSED SUCCESSFULLY!")


if __name__ == "__main__":
    main()
