import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import numpy as np

from fl_engine.dataset import DEFAULT_DEVICES, prepare_federated_data
from fl_engine.fedprox_client import IoTFedProxClient
from fl_engine.model import build_ids_model, deserialize_weights, evaluate_model, serialize_weights


def main():
    print("[1/4] Preparing CICIoT2023 Non-IID federated dataset...")
    data = prepare_federated_data(num_clients=5)
    print(f"  -> Dataset source: {data['source']} | Features: {data['num_features']} | Classes: {data['num_classes']}")
    for idx, (X_c, y_c) in enumerate(data["partitions"]):
        unique, counts = np.unique(y_c, return_counts=True)
        dist = dict(zip(unique.tolist(), counts.tolist()))
        print(f"  -> {DEFAULT_DEVICES[idx]['device_id']}: {len(y_c)} samples | class dist: {dist}")

    print("[2/4] Initializing global IDS model & 5 Flower FedProx clients...")
    global_model = build_ids_model(data["num_features"], data["num_classes"])
    global_weights = global_model.get_weights()

    clients = [
        IoTFedProxClient(
            device_id=DEFAULT_DEVICES[i]["device_id"],
            X_train=data["partitions"][i][0],
            y_train=data["partitions"][i][1],
            X_val=data["X_val"],
            y_val=data["y_val"],
            num_features=data["num_features"],
            num_classes=data["num_classes"],
        )
        for i in range(5)
    ]

    print("[3/4] Running 2 FedProx rounds across Flower clients...")
    for rnd in range(1, 3):
        updated_weights_list = []
        sample_counts = []
        for client in clients:
            w_new, n_samples, metrics = client.fit(global_weights, {"local_epochs": 2, "mu": 0.01})
            updated_weights_list.append(w_new)
            sample_counts.append(n_samples)
            print(f"  -> Round {rnd} | {client.device_id}: train_acc={metrics['accuracy']:.4f}, loss={metrics['loss']:.4f}")

        total = sum(sample_counts)
        global_weights = [
            sum(w[layer] * (n / total) for w, n in zip(updated_weights_list, sample_counts))
            for layer in range(len(global_weights))
        ]
        global_model.set_weights(global_weights)
        val_acc, val_f1 = evaluate_model(global_model, data["X_test"], data["y_test"])
        print(f"  => Global Round {rnd} Test Accuracy: {val_acc*100:.2f}% | F1-score: {val_f1*100:.2f}%")

    print("[4/4] Testing weight serialization round-trip...")
    raw = serialize_weights(global_weights)
    restored = deserialize_weights(raw)
    assert all(np.allclose(a, b) for a, b in zip(global_weights, restored)), "Weight mismatch!"
    print(f"  -> Serialized weights size: {len(raw)/1024:.1f} KB (exact round-trip verified)")
    print("PHASE 3 TEST PASSED SUCCESSFULLY!")


if __name__ == "__main__":
    main()
