import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import numpy as np

import config
from backend.db import DatabaseStore
from blockchain.contract_manager import BlockchainManager
from blockchain.crypto_utils import load_or_create_device_keys
from fl_engine.aggregator import SecureAggregator
from fl_engine.dataset import DEFAULT_DEVICES, prepare_federated_data
from fl_engine.fedprox_client import IoTFedProxClient
from fl_engine.model import build_ids_model, serialize_weights
from fl_engine.secure_submitter import submit_local_update
from ipfs_client.ipfs_store import IPFSClient


def main():
    print("[1/5] Preparing data, Blockchain, IPFS, and MongoDB...")
    data = prepare_federated_data(num_clients=5)
    bc = BlockchainManager()
    addr = bc.deploy_or_load(force_deploy=True)
    ipfs = IPFSClient()
    assert ipfs.is_alive(), "IPFS must be running"
    db = DatabaseStore()
    db.reset_all()
    print(f"  -> Contract: {addr} | MongoDB connected")

    print("[2/5] Registering 5 smart IoT devices on-chain & in MongoDB...")
    devices = []
    for idx, dev_meta in enumerate(DEFAULT_DEVICES):
        dev_id = dev_meta["device_id"]
        priv, pub = load_or_create_device_keys(dev_id, config.KEYS_DIR)
        acct = bc.accounts[idx + 1]
        reg_tx = bc.register_device(dev_id, pub, acct)
        db.upsert_device(
            {
                **dev_meta,
                "eth_address": acct,
                "public_key_pem": pub,
                "registered_tx": reg_tx,
            }
        )
        client = IoTFedProxClient(
            device_id=dev_id,
            X_train=data["partitions"][idx][0],
            y_train=data["partitions"][idx][1],
            X_val=data["X_val"],
            y_val=data["y_val"],
            num_features=data["num_features"],
            num_classes=data["num_classes"],
        )
        devices.append({"meta": dev_meta, "priv": priv, "acct": acct, "client": client})

    global_model = build_ids_model(data["num_features"], data["num_classes"])
    global_weights = global_model.get_weights()
    aggregator = SecureAggregator(
        blockchain=bc,
        ipfs=ipfs,
        db=db,
        num_features=data["num_features"],
        num_classes=data["num_classes"],
        X_val=data["X_val"],
        y_val=data["y_val"],
        X_test=data["X_test"],
        y_test=data["y_test"],
    )

    print("[3/5] Round 1: All 5 smart devices submit honest FedProx updates...")
    r1_subs = []
    for dev in devices:
        w_new, n_samples, _ = dev["client"].fit(global_weights, {"local_epochs": 2})
        sub = submit_local_update(
            dev["meta"]["device_id"], 1, w_new, dev["priv"], dev["acct"], ipfs, bc
        )
        sub["sampleCount"] = n_samples
        r1_subs.append(sub)

    r1_out = aggregator.verify_and_validate_round(1, r1_subs, global_weights)
    global_weights = r1_out["global_weights"]
    s1 = r1_out["round_summary"]
    print(f"  -> Round 1: accepted={s1['accepted_count']}, rejected={s1['rejected_count']}, acc={s1['global_accuracy']}%, f1={s1['global_f1']}%")
    for res in r1_out["update_results"]:
        print(f"     - {res['device_id']}: acc={res['val_accuracy']}%, cos={res['cosine_similarity']}, norm={res['norm_ratio']}, reason={res['status_reason']}")
    assert s1["accepted_count"] == 5 and s1["rejected_count"] == 0

    print("[4/5] Round 2: Simulating tampered weights (smart_camera_01) & poisoning attack (smart_lock_03)...")
    r2_subs = []
    for dev in devices:
        dev_id = dev["meta"]["device_id"]
        w_new, n_samples, _ = dev["client"].fit(global_weights, {"local_epochs": 2})

        if dev_id == "smart_camera_01":
            # Tamper payload after signing -> caught by SHA-256 mismatch
            sub = submit_local_update(
                dev_id, 2, w_new, dev["priv"], dev["acct"], ipfs, bc,
                tamper_bytes=b"corrupted_tampered_bytes_payload"
            )
        elif dev_id == "smart_lock_03":
            # Sign-flip & scale poisoning attack -> caught by validation defense
            poisoned_w = [(-15.0 * (w - g)) + g for w, g in zip(w_new, global_weights)]
            sub = submit_local_update(dev_id, 2, poisoned_w, dev["priv"], dev["acct"], ipfs, bc)
        else:
            sub = submit_local_update(dev_id, 2, w_new, dev["priv"], dev["acct"], ipfs, bc)

        sub["sampleCount"] = n_samples
        r2_subs.append(sub)

    r2_out = aggregator.verify_and_validate_round(2, r2_subs, global_weights)
    s2 = r2_out["round_summary"]
    print(f"  -> Round 2: accepted={s2['accepted_count']}, rejected={s2['rejected_count']}, acc={s2['global_accuracy']}%, f1={s2['global_f1']}%")
    for res in r2_out["update_results"]:
        print(f"     - {res['device_id']}: verified={res['verified']}, accepted={res['accepted']}, reason={res['status_reason']}")

    assert s2["accepted_count"] == 3 and s2["rejected_count"] == 2
    assert s2["global_accuracy"] >= 90.0

    print("[5/5] Verifying compromised devices flagged in MongoDB...")
    devs_db = {d["device_id"]: d for d in db.get_devices()}
    assert devs_db["smart_camera_01"]["compromised"] is True
    assert devs_db["smart_lock_03"]["compromised"] is True
    assert devs_db["smart_thermostat_02"]["compromised"] is False
    print("  -> Compromised devices flagged properly; healthy devices remain clean!")
    print("PHASE 5 TEST PASSED SUCCESSFULLY!")


if __name__ == "__main__":
    main()
