import glob
import os
import pickle
from typing import Dict, List, Optional, Tuple

import numpy as np
import pandas as pd
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler

import config

FEATURE_NAMES: List[str] = [
    "flow_duration",
    "header_length",
    "protocol_type",
    "duration",
    "rate",
    "srate",
    "drate",
    "syn_flag_number",
    "ack_flag_number",
    "psh_flag_number",
    "rst_flag_number",
    "tot_sum",
    "min_pkt",
    "max_pkt",
    "avg_pkt",
    "std_pkt",
    "tot_size",
    "iat",
    "pkt_number",
    "magnitude",
    "radius",
    "covariance",
    "variance",
    "weight",
]

THREAT_LABELS: Dict[int, str] = {
    0: "Benign",
    1: "Data_Exfiltration_Malware",
    2: "Botnet_Malware",
    3: "DDoS_Flood",
    4: "Recon_PortScan",
}

DEFAULT_DEVICES: List[Dict[str, object]] = [
    {"device_id": "smart_camera_01", "device_type": "Smart Security Camera", "location": "Main Entrance", "is_physical": False},
    {"device_id": "smart_thermostat_02", "device_type": "Smart Thermostat", "location": "Living Room", "is_physical": False},
    {"device_id": "smart_lock_03", "device_type": "Smart Door Lock", "location": "Front Gate", "is_physical": False},
    {"device_id": "smart_health_04", "device_type": "Smart Health Sensor", "location": "Care Room", "is_physical": False},
    {"device_id": "smart_gateway_05", "device_type": "Smart Home Hub", "location": "Network Core", "is_physical": False},
]


def _map_ciciot2023_label(raw_label: str) -> int:
    """Map all 34 official CICIoT2023 attack/benign labels into 5 smart-device threat classes."""
    lbl = str(raw_label).strip().lower()
    if "benign" in lbl:
        return 0
    if any(
        k in lbl
        for k in (
            "exfil",
            "backdoor",
            "commandinjection",
            "xss",
            "sqlinjection",
            "sql",
            "uploading_attack",
            "browserhijacking",
            "hijack",
            "mitm",
            "arpspoofing",
            "spoofing",
            "spoof",
            "theft",
        )
    ):
        return 1
    if any(k in lbl for k in ("mirai", "bot", "malware", "dictionarybruteforce", "bruteforce")):
        return 2
    if any(k in lbl for k in ("ddos", "dos-", "dos_", "flood")):
        return 3
    if any(k in lbl for k in ("recon", "vulnerabilityscan", "scan", "ping", "osscan")):
        return 4
    return 1


def generate_synthetic_ciciot2023(
    n_samples: int = 6000, seed: int = 42
) -> Tuple[np.ndarray, np.ndarray]:
    """
    Generate realistic CICIoT2023-style IoT traffic flows covering normal traffic,
    data-theft malware, botnet C2, DDoS floods, and reconnaissance scans.
    """
    rng = np.random.default_rng(seed)
    n_features = len(FEATURE_NAMES)
    per_class = n_samples // len(THREAT_LABELS)

    X_parts = []
    y_parts = []

    class_profiles = {
        0: {"mean": 0.0, "std": 0.7, "shift": [0.2, 0.1, 6, 0.3, 1.0, 0.8, 0.8, 0, 1, 0, 0, 1.2, 0.5, 1.0, 0.8, 0.3, 1.0, 1.5, 1.0, 0.8, 0.4, 0.2, 0.3, 0.5]},
        1: {"mean": 0.3, "std": 0.65, "shift": [3.0, 1.8, 6, 2.5, 2.4, 4.2, 0.3, 0, 1, 1, 0, 4.5, 1.2, 3.8, 3.2, 1.4, 4.8, 0.4, 2.8, 3.2, 1.8, 1.5, 1.4, 2.6]},
        2: {"mean": 0.2, "std": 0.65, "shift": [1.4, 2.2, 6, 1.2, 3.2, 2.6, 2.1, 1, 0, 1, 1, 2.2, 0.4, 1.6, 1.2, 2.1, 2.0, 0.15, 3.5, 2.0, 2.4, 2.2, 2.0, 1.8]},
        3: {"mean": 0.4, "std": 0.7, "shift": [0.3, 0.8, 17, 0.2, 5.5, 5.2, 0.1, 1, 0, 0, 0, 3.6, 0.2, 0.9, 0.6, 0.4, 3.2, 0.02, 5.8, 1.4, 0.8, 0.6, 0.5, 3.9]},
        4: {"mean": 0.1, "std": 0.6, "shift": [0.1, 0.4, 6, 0.1, 2.9, 2.8, 0.4, 1, 0, 0, 1, 0.4, 0.1, 0.3, 0.2, 0.9, 0.3, 0.08, 2.2, 0.3, 1.9, 1.7, 2.5, 0.9]},
    }

    for cls_id, prof in class_profiles.items():
        base = rng.normal(loc=prof["mean"], scale=prof["std"], size=(per_class, n_features))
        shift = np.array(prof["shift"], dtype=np.float32)
        samples = np.abs(base + shift)
        X_parts.append(samples.astype(np.float32))
        y_parts.append(np.full(per_class, cls_id, dtype=np.int64))

    X = np.vstack(X_parts)
    y = np.concatenate(y_parts)
    perm = rng.permutation(len(y))
    return X[perm], y[perm]


def load_dataset(
    data_dir: Optional[str] = None, max_rows: int = config.MAX_CSV_ROWS, seed: int = 42
) -> Tuple[np.ndarray, np.ndarray, str, List[str]]:
    """
    Load one or more real CICIoT2023 CSV files from data_dir (preserving all numeric
    feature columns dynamically); otherwise fall back to synthetic CICIoT2023 flows.
    """
    data_dir = data_dir or config.DATA_DIR
    os.makedirs(data_dir, exist_ok=True)
    csv_files = sorted(glob.glob(os.path.join(data_dir, "*.csv")))

    if csv_files:
        per_file_rows = max(1000, max_rows // len(csv_files))
        frames = []
        for csv_path in csv_files:
            df_part = pd.read_csv(csv_path, nrows=per_file_rows)
            df_part.columns = [str(c).strip() for c in df_part.columns]
            label_col = next((c for c in df_part.columns if c.lower() == "label"), None)
            if label_col is not None:
                if label_col != "label":
                    df_part = df_part.rename(columns={label_col: "label"})
                frames.append(df_part)

        if frames:
            df = pd.concat(frames, ignore_index=True)
            if len(df) > max_rows:
                df = df.sample(n=max_rows, random_state=seed).reset_index(drop=True)

            numeric_df = df.drop(columns=["label"]).select_dtypes(include=[np.number])
            numeric_df = numeric_df.replace([np.inf, -np.inf], np.nan).fillna(0.0)
            # Clip extreme values to prevent gradient explosions on raw packet counters
            numeric_df = numeric_df.clip(lower=-1e9, upper=1e9)

            feature_names = [str(c).strip() for c in numeric_df.columns]
            X = numeric_df.to_numpy(dtype=np.float32)
            y = df["label"].map(_map_ciciot2023_label).to_numpy(dtype=np.int64)

            source_label = (
                f"csv:{os.path.basename(csv_files[0])}"
                if len(csv_files) == 1
                else f"csv:{len(csv_files)}_files ({os.path.basename(csv_files[0])}...)"
            )
            return X, y, source_label, feature_names

    X, y = generate_synthetic_ciciot2023(n_samples=6000, seed=seed)
    return X, y, "synthetic_ciciot2023", list(FEATURE_NAMES)


def create_non_iid_partitions(
    X_train: np.ndarray,
    y_train: np.ndarray,
    num_clients: int,
    alpha: float = 0.5,
    seed: int = 42,
) -> List[Tuple[np.ndarray, np.ndarray]]:
    """
    Partition training data across IoT edge clients in a Non-IID fashion using
    a Dirichlet distribution over class labels.
    """
    rng = np.random.default_rng(seed)
    present_classes = np.unique(y_train)
    client_indices: List[List[int]] = [[] for _ in range(num_clients)]

    for cls in present_classes:
        idx = np.where(y_train == cls)[0]
        if len(idx) == 0:
            continue
        rng.shuffle(idx)
        proportions = rng.dirichlet(np.repeat(alpha, num_clients))
        proportions = np.maximum(proportions, 0.05)
        proportions = proportions / proportions.sum()
        splits = (np.cumsum(proportions)[:-1] * len(idx)).astype(int)
        for cid, part in enumerate(np.split(idx, splits)):
            client_indices[cid].extend(part.tolist())

    partitions = []
    for cid in range(num_clients):
        c_idx = np.array(client_indices[cid], dtype=np.int64)
        rng.shuffle(c_idx)
        partitions.append((X_train[c_idx], y_train[c_idx]))
    return partitions


def prepare_federated_data(
    num_clients: int = config.NUM_CLIENTS, seed: int = 42
) -> Dict[str, object]:
    """
    Load dataset (real CICIoT2023 CSV if present, else synthetic), scale features,
    split into train / aggregator validation / test, save preprocessor metadata & sample pool.
    """
    X, y, source, feature_names = load_dataset(seed=seed)

    # Filter out any ultra-rare class with <3 samples so stratified split succeeds cleanly
    unique_cls, cls_counts = np.unique(y, return_counts=True)
    valid_cls = unique_cls[cls_counts >= 3]
    if len(valid_cls) < len(unique_cls):
        mask = np.isin(y, valid_cls)
        X, y = X[mask], y[mask]

    X_train_val, X_test, y_train_val, y_test = train_test_split(
        X, y, test_size=0.20, random_state=seed, stratify=y
    )
    X_train, X_val, y_train, y_val = train_test_split(
        X_train_val, y_train_val, test_size=0.15, random_state=seed, stratify=y_train_val
    )

    scaler = StandardScaler()
    X_train_scaled = scaler.fit_transform(X_train).astype(np.float32)
    X_val_scaled = scaler.transform(X_val).astype(np.float32)
    X_test_scaled = scaler.transform(X_test).astype(np.float32)

    os.makedirs(config.MODELS_DIR, exist_ok=True)
    preprocessor_path = os.path.join(config.MODELS_DIR, "preprocessor.pkl")
    with open(preprocessor_path, "wb") as f:
        pickle.dump(
            {
                "scaler": scaler,
                "feature_names": feature_names,
                "threat_labels": THREAT_LABELS,
                "source": source,
                "num_samples": int(len(y)),
            },
            f,
        )

    # Save unscaled test pool so simulator/testing uses the exact loaded dataset distribution
    np.savez_compressed(
        os.path.join(config.MODELS_DIR, "sample_pool.npz"),
        X=X_test.astype(np.float32),
        y=y_test.astype(np.int64),
    )

    partitions = create_non_iid_partitions(X_train_scaled, y_train, num_clients=num_clients, seed=seed)

    return {
        "source": source,
        "feature_names": feature_names,
        "num_features": X_train_scaled.shape[1],
        "num_classes": len(THREAT_LABELS),
        "num_samples": int(len(y)),
        "partitions": partitions,
        "X_val": X_val_scaled,
        "y_val": y_val,
        "X_test": X_test_scaled,
        "y_test": y_test,
        "scaler": scaler,
    }
