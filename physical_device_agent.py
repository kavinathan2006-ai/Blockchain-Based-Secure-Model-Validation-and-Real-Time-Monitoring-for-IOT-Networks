"""
Standalone Physical IoT Device Agent
Run this script on any physical smart device (Raspberry Pi, Linux gateway, or
another laptop on your Wi-Fi/LAN) to:
  1. Register with the Blockchain + FL server (ECDSA keypair + Ethereum address)
  2. Stream live network telemetry to the Real-Time Threat Monitor (--mode live / demo-theft / replay-csv)
  3. Run real on-device FedProx training and submit ECDSA-signed weights (--mode fl-train / fl-poison)

Requirements on physical device:
  - Monitoring only: pip install requests
  - On-device FL training: pip install requests numpy cryptography
"""
import argparse
import base64
import csv
import hashlib
import io
import os
import random
import socket
import time
from typing import Any, Dict, List, Optional, Tuple

import requests


def get_local_ip() -> str:
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        return "127.0.0.1"


def load_or_generate_keys(device_id: str, key_dir: str = ".device_keys") -> Tuple[Optional[str], Optional[str]]:
    """Generate/load local ECDSA P-256 keypair if cryptography is installed."""
    try:
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import ec
    except ImportError:
        return None, None

    os.makedirs(key_dir, exist_ok=True)
    priv_path = os.path.join(key_dir, f"{device_id}_private.pem")
    pub_path = os.path.join(key_dir, f"{device_id}_public.pem")
    if os.path.exists(priv_path) and os.path.exists(pub_path):
        return open(priv_path, "r", encoding="utf-8").read(), open(pub_path, "r", encoding="utf-8").read()

    key = ec.generate_private_key(ec.SECP256R1())
    priv_pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode("utf-8")
    pub_pem = key.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("utf-8")
    with open(priv_path, "w", encoding="utf-8") as f:
        f.write(priv_pem)
    with open(pub_path, "w", encoding="utf-8") as f:
        f.write(pub_pem)
    return priv_pem, pub_pem


def sign_sha256_ecdsa(private_key_pem: str, digest: bytes) -> bytes:
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    priv = serialization.load_pem_private_key(private_key_pem.encode("utf-8"), password=None)
    return priv.sign(digest, ec.ECDSA(hashes.SHA256()))


def register_device(
    server_url: str,
    device_id: str,
    device_type: str,
    location: str,
    public_key_pem: Optional[str] = None,
) -> Dict[str, Any]:
    payload: Dict[str, Any] = {
        "device_id": device_id,
        "device_type": device_type,
        "location": location,
        "ip_address": get_local_ip(),
    }
    if public_key_pem:
        payload["public_key_pem"] = public_key_pem

    resp = requests.post(
        f"{server_url.rstrip('/')}/api/devices/register",
        json=payload,
        timeout=15,
    )
    resp.raise_for_status()
    data = resp.json()["device"]
    print(f"[REGISTERED] {device_id} | Eth: {data['eth_address']} | Tx: {data['registered_tx']}")
    return data


def _map_label_str(raw: str) -> int:
    lbl = str(raw).strip().lower()
    if "benign" in lbl:
        return 0
    if any(k in lbl for k in ("exfil", "backdoor", "commandinjection", "xss", "sql", "hijack", "mitm", "spoof", "theft")):
        return 1
    if any(k in lbl for k in ("mirai", "bot", "malware", "bruteforce")):
        return 2
    if any(k in lbl for k in ("ddos", "dos-", "dos_", "flood")):
        return 3
    if any(k in lbl for k in ("recon", "scan", "ping")):
        return 4
    return 1


def _load_local_training_data(
    feature_names: List[str],
    scaler_mean: List[float],
    scaler_scale: List[float],
    csv_path: str = "",
    n_samples: int = 300,
):
    import numpy as np

    mean = np.array(scaler_mean, dtype=np.float32)
    scale = np.where(np.array(scaler_scale, dtype=np.float32) == 0, 1.0, np.array(scaler_scale, dtype=np.float32))

    if csv_path and os.path.exists(csv_path):
        X_rows, y_rows = [], []
        with open(csv_path, "r", encoding="utf-8", errors="ignore") as f:
            reader = csv.DictReader(f)
            for idx, row in enumerate(reader):
                if idx >= n_samples:
                    break
                norm_row = {str(k).strip().lower().replace(" ", "_"): v for k, v in row.items() if k}
                vec = []
                for fname in feature_names:
                    try:
                        vec.append(float(norm_row.get(fname.strip().lower().replace(" ", "_"), 0.0)))
                    except (TypeError, ValueError):
                        vec.append(0.0)
                X_rows.append(vec)
                y_rows.append(_map_label_str(norm_row.get("label", "benign")))
        X = (np.array(X_rows, dtype=np.float32) - mean) / scale
        return X, np.array(y_rows, dtype=np.int64)

    # Generate realistic local device traffic aligned with CICIoT2023 feature profiles
    rng = np.random.default_rng()
    n_feat = len(feature_names)
    X_list, y_list = [], []
    per_cls = max(30, n_samples // 5)
    profiles = {
        0: [0.2, 0.1, 6, 0.3, 1.0, 0.8, 0.8, 0, 1, 0, 0, 1.2, 0.5, 1.0, 0.8, 0.3, 1.0, 1.5, 1.0, 0.8, 0.4, 0.2, 0.3, 0.5],
        1: [3.0, 1.8, 6, 2.5, 2.4, 4.2, 0.3, 0, 1, 1, 0, 4.5, 1.2, 3.8, 3.2, 1.4, 4.8, 0.4, 2.8, 3.2, 1.8, 1.5, 1.4, 2.6],
        2: [1.4, 2.2, 6, 1.2, 3.2, 2.6, 2.1, 1, 0, 1, 1, 2.2, 0.4, 1.6, 1.2, 2.1, 2.0, 0.15, 3.5, 2.0, 2.4, 2.2, 2.0, 1.8],
        3: [0.3, 0.8, 17, 0.2, 5.5, 5.2, 0.1, 1, 0, 0, 0, 3.6, 0.2, 0.9, 0.6, 0.4, 3.2, 0.02, 5.8, 1.4, 0.8, 0.6, 0.5, 3.9],
        4: [0.1, 0.4, 6, 0.1, 2.9, 2.8, 0.4, 1, 0, 0, 1, 0.4, 0.1, 0.3, 0.2, 0.9, 0.3, 0.08, 2.2, 0.3, 1.9, 1.7, 2.5, 0.9],
    }
    for cls_id in range(5):
        base = rng.normal(loc=0.2, scale=0.6, size=(per_cls, n_feat)).astype(np.float32)
        if n_feat == 24:
            shift = np.array(profiles[cls_id], dtype=np.float32)
            raw = np.abs(base + shift)
        else:
            raw = np.abs(base + cls_id * 1.1)
        scaled = (raw - mean) / scale
        X_list.append(scaled.astype(np.float32))
        y_list.append(np.full(per_cls, cls_id, dtype=np.int64))
    X = np.vstack(X_list)
    y = np.concatenate(y_list)
    perm = rng.permutation(len(y))
    return X[perm], y[perm]


def _train_fedprox_numpy(
    global_weights: List[Any],
    X: Any,
    y: Any,
    epochs: int,
    batch_size: int,
    lr: float,
    mu: float,
):
    """
    Pure-NumPy FedProx MLP trainer matching TensorFlow's 4-Dense-layer architecture:
      Dense(128, relu) -> Dense(64, relu) -> Dense(32, relu) -> Dense(C, softmax)
    Runs on Raspberry Pi / edge Linux without requiring TensorFlow installed.
    """
    import numpy as np

    weights = [w.astype(np.float32).copy() for w in global_weights]
    ref_weights = [w.astype(np.float32).copy() for w in global_weights]
    m = [np.zeros_like(w) for w in weights]
    v = [np.zeros_like(w) for w in weights]
    beta1, beta2, eps = 0.9, 0.999, 1e-7
    step = 0
    n = len(X)

    for _ in range(epochs):
        perm = np.random.permutation(n)
        for start in range(0, n, batch_size):
            idx = perm[start : start + batch_size]
            xb, yb = X[idx], y[idx]
            bs = len(xb)

            # Forward
            z1 = xb @ weights[0] + weights[1]
            a1 = np.maximum(0.0, z1)
            z2 = a1 @ weights[2] + weights[3]
            a2 = np.maximum(0.0, z2)
            z3 = a2 @ weights[4] + weights[5]
            a3 = np.maximum(0.0, z3)
            logits = a3 @ weights[6] + weights[7]
            logits -= np.max(logits, axis=1, keepdims=True)
            exp_l = np.exp(logits)
            probs = exp_l / np.sum(exp_l, axis=1, keepdims=True)

            # Backward (CrossEntropy + FedProx proximal gradient mu * (w - w_global))
            dz4 = probs.copy()
            dz4[np.arange(bs), yb] -= 1.0
            dz4 /= bs

            gW4 = a3.T @ dz4 + mu * (weights[6] - ref_weights[6])
            gb4 = np.sum(dz4, axis=0) + mu * (weights[7] - ref_weights[7])

            da3 = dz4 @ weights[6].T
            dz3 = da3 * (z3 > 0)
            gW3 = a2.T @ dz3 + mu * (weights[4] - ref_weights[4])
            gb3 = np.sum(dz3, axis=0) + mu * (weights[5] - ref_weights[5])

            da2 = dz3 @ weights[4].T
            dz2 = da2 * (z2 > 0)
            gW2 = a1.T @ dz2 + mu * (weights[2] - ref_weights[2])
            gb2 = np.sum(dz2, axis=0) + mu * (weights[3] - ref_weights[3])

            da1 = dz2 @ weights[2].T
            dz1 = da1 * (z1 > 0)
            gW1 = xb.T @ dz1 + mu * (weights[0] - ref_weights[0])
            gb1 = np.sum(dz1, axis=0) + mu * (weights[1] - ref_weights[1])

            grads = [gW1, gb1, gW2, gb2, gW3, gb3, gW4, gb4]
            step += 1
            for i in range(len(weights)):
                m[i] = beta1 * m[i] + (1.0 - beta1) * grads[i]
                v[i] = beta2 * v[i] + (1.0 - beta2) * (grads[i] ** 2)
                m_hat = m[i] / (1.0 - beta1 ** step)
                v_hat = v[i] / (1.0 - beta2 ** step)
                weights[i] -= lr * m_hat / (np.sqrt(v_hat) + eps)

    return weights


def run_on_device_fl_round(
    server_url: str,
    device_id: str,
    private_key_pem: str,
    csv_path: str = "",
    poison: bool = False,
) -> Dict[str, Any]:
    """Download global model, train FedProx locally in NumPy, sign, and submit."""
    import numpy as np

    resp = requests.get(f"{server_url.rstrip('/')}/api/fl/global-model", timeout=20)
    resp.raise_for_status()
    pkg = resp.json()

    raw_global = base64.b64decode(pkg["weights_b64"])
    with np.load(io.BytesIO(raw_global)) as npz:
        keys = sorted(npz.files, key=lambda k: int(k.split("_")[1]))
        global_weights = [npz[k] for k in keys]

    X_local, y_local = _load_local_training_data(
        feature_names=pkg["feature_names"],
        scaler_mean=pkg["scaler_mean"],
        scaler_scale=pkg["scaler_scale"],
        csv_path=csv_path,
    )
    print(f"[FL-TRAIN] {device_id} training FedProx locally on {len(y_local)} samples (round {pkg['round']})...")

    if poison:
        updated_weights = [(-15.0 * w) for w in global_weights]
        print(f"[FL-POISON] {device_id} injecting poisoned weights to test defense!")
    else:
        updated_weights = _train_fedprox_numpy(
            global_weights=global_weights,
            X=X_local,
            y=y_local,
            epochs=int(pkg.get("local_epochs", 4)),
            batch_size=int(pkg.get("batch_size", 64)),
            lr=float(pkg.get("learning_rate", 0.003)),
            mu=float(pkg.get("fedprox_mu", 0.01)),
        )

    buf = io.BytesIO()
    np.savez_compressed(buf, **{f"arr_{i}": w for i, w in enumerate(updated_weights)})
    weights_bytes = buf.getvalue()
    sha256_bytes = hashlib.sha256(weights_bytes).digest()
    signature = sign_sha256_ecdsa(private_key_pem, sha256_bytes)

    sub_resp = requests.post(
        f"{server_url.rstrip('/')}/api/fl/submit-external",
        json={
            "device_id": device_id,
            "weights_b64": base64.b64encode(weights_bytes).decode("ascii"),
            "sha256_hex": sha256_bytes.hex(),
            "signature_hex": signature.hex(),
            "sample_count": int(len(y_local)),
        },
        timeout=30,
    )
    sub_resp.raise_for_status()
    res = sub_resp.json()
    upd = res["update_result"]
    rnd = res["round_summary"]
    print(
        f"[FL-SUBMIT] Round {rnd['round']} | Verified={upd['verified']} | "
        f"Accepted={upd['accepted']} ({upd['status_reason']}) | Global Acc={rnd['global_accuracy']}%"
    )
    return res


def sample_os_net_stats(interval: float = 1.0) -> Dict[str, float]:
    try:
        with open("/proc/net/dev", "r", encoding="utf-8") as f:
            lines1 = f.readlines()[2:]
        rx1, tx1, pkts1 = 0, 0, 0
        for line in lines1:
            parts = line.split()
            if len(parts) >= 11 and not parts[0].startswith("lo"):
                rx1 += int(parts[1])
                pkts1 += int(parts[2]) + int(parts[10])
                tx1 += int(parts[9])

        time.sleep(interval)

        with open("/proc/net/dev", "r", encoding="utf-8") as f:
            lines2 = f.readlines()[2:]
        rx2, tx2, pkts2 = 0, 0, 0
        for line in lines2:
            parts = line.split()
            if len(parts) >= 11 and not parts[0].startswith("lo"):
                rx2 += int(parts[1])
                pkts2 += int(parts[2]) + int(parts[10])
                tx2 += int(parts[9])

        return {
            "bytes_sent": float(max(0, tx2 - tx1)),
            "bytes_recv": float(max(0, rx2 - rx1)),
            "packet_count": float(max(1, pkts2 - pkts1)),
            "duration_sec": interval,
            "protocol": 6.0,
            "ack_flag": 1.0,
        }
    except Exception:
        time.sleep(interval)
        return {
            "bytes_sent": random.uniform(400.0, 2200.0),
            "bytes_recv": random.uniform(500.0, 2800.0),
            "packet_count": float(random.randint(4, 24)),
            "duration_sec": interval,
            "protocol": 6.0,
            "ack_flag": 1.0,
        }


def stream_csv_flows(server_url: str, device_id: str, csv_path: str, interval: float) -> None:
    with open(csv_path, "r", encoding="utf-8", errors="ignore") as f:
        reader = csv.DictReader(f)
        for row in reader:
            features = {}
            for k, v in row.items():
                if k and k.strip().lower() != "label":
                    try:
                        features[k.strip()] = float(v)
                    except (TypeError, ValueError):
                        features[k.strip()] = 0.0
            resp = requests.post(
                f"{server_url.rstrip('/')}/api/ingest",
                json={"device_id": device_id, "features": features},
                timeout=10,
            )
            ev = resp.json().get("event", {})
            print(
                f"[INGEST] {device_id} -> {ev.get('threat_type')} "
                f"({ev.get('confidence')}%, severity={ev.get('severity')})"
            )
            time.sleep(interval)


def stream_live_or_demo(
    server_url: str, device_id: str, mode: str, interval: float
) -> None:
    while True:
        if mode == "demo-theft":
            features = {
                "bytes_sent": random.uniform(450000.0, 950000.0),
                "bytes_recv": random.uniform(200.0, 1200.0),
                "packet_count": float(random.randint(350, 700)),
                "duration_sec": 2.5,
                "protocol": 6.0,
                "psh_flag": 1.0,
                "ack_flag": 1.0,
            }
        else:
            features = sample_os_net_stats(interval=interval)

        resp = requests.post(
            f"{server_url.rstrip('/')}/api/ingest",
            json={"device_id": device_id, "features": features},
            timeout=10,
        )
        if resp.status_code == 200:
            ev = resp.json()["event"]
            print(
                f"[TELEMETRY] {device_id} -> {ev['threat_type']} "
                f"({ev['confidence']}%, malicious={ev['is_malicious']}, severity={ev['severity']})"
            )
        else:
            print("[ERROR]", resp.status_code, resp.text)
        if mode == "demo-theft":
            time.sleep(interval)


def main():
    parser = argparse.ArgumentParser(description="Physical IoT Device Agent")
    parser.add_argument("--server", default="http://127.0.0.1:5000", help="Dashboard server URL")
    parser.add_argument("--device-id", required=True, help="Unique physical device ID")
    parser.add_argument("--device-type", default="Physical Raspberry Pi Sensor")
    parser.add_argument("--location", default="Lab / Field")
    parser.add_argument(
        "--mode",
        choices=["live", "demo-theft", "replay-csv", "fl-train", "fl-poison"],
        default="live",
        help="live | demo-theft | replay-csv | fl-train (on-device FedProx) | fl-poison",
    )
    parser.add_argument("--csv", default="", help="Optional local CSV path for replay-csv or fl-train")
    parser.add_argument("--interval", type=float, default=2.0)
    args = parser.parse_args()

    priv_pem, pub_pem = load_or_generate_keys(args.device_id)
    reg = register_device(args.server, args.device_id, args.device_type, args.location, pub_pem)
    effective_priv = priv_pem or reg.get("private_key_pem")

    if args.mode in ("fl-train", "fl-poison"):
        if not effective_priv:
            raise RuntimeError("ECDSA private key required for fl-train (install 'cryptography').")
        run_on_device_fl_round(
            server_url=args.server,
            device_id=args.device_id,
            private_key_pem=effective_priv,
            csv_path=args.csv,
            poison=(args.mode == "fl-poison"),
        )
    elif args.mode == "replay-csv":
        if not args.csv:
            raise ValueError("--csv is required for replay-csv mode")
        stream_csv_flows(args.server, args.device_id, args.csv, args.interval)
    else:
        stream_live_or_demo(args.server, args.device_id, args.mode, args.interval)


if __name__ == "__main__":
    main()
