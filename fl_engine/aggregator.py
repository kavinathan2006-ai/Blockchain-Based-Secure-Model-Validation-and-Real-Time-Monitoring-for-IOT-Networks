import os
from typing import Any, Dict, List, Optional, Tuple

import numpy as np

import config
from backend.db import DatabaseStore
from blockchain.contract_manager import BlockchainManager
from blockchain.crypto_utils import compute_sha256_bytes, verify_signature
from fl_engine.model import (
    build_ids_model,
    deserialize_weights,
    evaluate_model,
    serialize_weights,
)
from ipfs_client.ipfs_store import IPFSClient


def _flatten_weights(weights: List[np.ndarray]) -> np.ndarray:
    return np.concatenate([w.ravel().astype(np.float64) for w in weights])


def _cosine_similarity(a: np.ndarray, b: np.ndarray) -> float:
    norm_a = np.linalg.norm(a)
    norm_b = np.linalg.norm(b)
    if norm_a == 0.0 or norm_b == 0.0:
        return 0.0
    return float(np.dot(a, b) / (norm_a * norm_b))


class SecureAggregator:
    """
    Modules 4 & 5 (Steps 8-10):
      8. Cryptographic verification (identity, ECDSA signature, IPFS SHA-256 hash)
      9. Model quality & poisoning validation (accuracy gate, cosine similarity, norm ratio)
      10. Safe aggregation of verified updates into the global IDS model
    """

    def __init__(
        self,
        blockchain: BlockchainManager,
        ipfs: IPFSClient,
        db: Optional[DatabaseStore],
        num_features: int,
        num_classes: int,
        X_val: np.ndarray,
        y_val: np.ndarray,
        X_test: np.ndarray,
        y_test: np.ndarray,
    ):
        self.blockchain = blockchain
        self.ipfs = ipfs
        self.db = db
        self.num_features = num_features
        self.num_classes = num_classes
        self.X_val = X_val
        self.y_val = y_val
        self.X_test = X_test
        self.y_test = y_test
        self.eval_model = build_ids_model(num_features, num_classes)

    def verify_and_validate_round(
        self,
        round_num: int,
        submissions: List[Dict[str, Any]],
        global_weights: List[np.ndarray],
    ) -> Dict[str, Any]:
        """Verify, validate, and aggregate local updates for a single FL round."""
        flat_global = _flatten_weights(global_weights)
        candidates: List[Dict[str, Any]] = []
        results: List[Dict[str, Any]] = []

        # Step 8: Cryptographic & integrity verification + validation accuracy check
        for sub in submissions:
            update_id = sub["updateId"]
            upd = self.blockchain.get_update(update_id)
            device_id = upd["deviceId"]
            dev = self.blockchain.get_device(device_id)

            record: Dict[str, Any] = {
                "update_id": update_id,
                "round": round_num,
                "device_id": device_id,
                "ipfs_cid": upd["ipfsCid"],
                "sha256_hash": upd["sha256Hash"],
                "tx_hash": sub.get("txHash", ""),
                "verified": False,
                "accepted": False,
                "status_reason": "UNKNOWN",
                "val_accuracy": 0.0,
                "cosine_similarity": 0.0,
                "norm_ratio": 0.0,
            }

            if not dev["isRegistered"] or dev["deviceAddress"] != upd["submitter"]:
                record["status_reason"] = "UNREGISTERED_OR_SPOOFED_DEVICE"
                self._finalize_rejection(record, "Device Identity Spoofing")
                results.append(record)
                continue

            if not verify_signature(dev["publicKeyPem"], upd["sha256Bytes"], upd["signatureBytes"]):
                record["status_reason"] = "INVALID_SIGNATURE"
                self._finalize_rejection(record, "Invalid Digital Signature")
                results.append(record)
                continue

            raw_bytes = self.ipfs.download_bytes(upd["ipfsCid"])
            actual_hash = compute_sha256_bytes(raw_bytes)
            if actual_hash != upd["sha256Bytes"]:
                record["status_reason"] = "HASH_MISMATCH_TAMPERED"
                self._finalize_rejection(record, "Tampered Model Weights (SHA-256 Mismatch)")
                results.append(record)
                continue

            record["verified"] = True
            try:
                local_weights = deserialize_weights(raw_bytes)
            except Exception:
                record["status_reason"] = "CORRUPT_WEIGHT_PAYLOAD"
                self._finalize_rejection(record, "Corrupt Model Weight Payload")
                results.append(record)
                continue

            if any(not np.all(np.isfinite(w)) for w in local_weights):
                record["status_reason"] = "POISONED_NAN_WEIGHTS"
                self._finalize_rejection(record, "Model Poisoning (NaN/Inf Weights)")
                results.append(record)
                continue

            self.eval_model.set_weights(local_weights)
            val_acc, val_f1 = evaluate_model(self.eval_model, self.X_val, self.y_val)
            record["val_accuracy"] = round(val_acc * 100.0, 2)

            delta = _flatten_weights(local_weights) - flat_global
            candidates.append(
                {
                    "record": record,
                    "weights": local_weights,
                    "delta": delta,
                    "norm": float(np.linalg.norm(delta)),
                    "val_acc": val_acc,
                    "sample_count": int(sub.get("sampleCount", 1)),
                }
            )

        # Step 9: Cross-client poisoning defense (accuracy gate + cosine similarity + norm outlier)
        accepted_weights: List[List[np.ndarray]] = []
        accepted_counts: List[int] = []

        if candidates:
            # Allow slightly lower validation gate on cold-start Round 1 for Non-IID convergence
            min_acc_gate = 0.22 if round_num == 1 else config.MIN_VALIDATION_ACCURACY
            clean_deltas = [
                c["delta"] for c in candidates if c["val_acc"] >= min_acc_gate
            ] or [c["delta"] for c in candidates]
            median_delta = np.median(np.vstack(clean_deltas), axis=0)
            norms = [c["norm"] for c in candidates if c["norm"] > 0]
            median_norm = float(np.median(norms)) if norms else 1.0

            for cand in candidates:
                rec = cand["record"]
                cos_sim = _cosine_similarity(cand["delta"], median_delta)
                norm_ratio = cand["norm"] / max(median_norm, 1e-8)
                rec["cosine_similarity"] = round(cos_sim, 4)
                rec["norm_ratio"] = round(norm_ratio, 4)

                if cand["val_acc"] < min_acc_gate:
                    rec["status_reason"] = "POISONED_LOW_ACCURACY"
                    self._finalize_rejection(rec, "Model Poisoning (Low Validation Accuracy)")
                elif len(candidates) >= 3 and cos_sim < config.MIN_COSINE_SIMILARITY:
                    rec["status_reason"] = "POISONED_COSINE_OUTLIER"
                    self._finalize_rejection(rec, "Model Poisoning (Directional Gradient Outlier)")
                elif len(candidates) >= 3 and norm_ratio > config.MAX_WEIGHT_NORM_RATIO:
                    rec["status_reason"] = "POISONED_NORM_ANOMALY"
                    self._finalize_rejection(rec, "Model Poisoning (Abnormal Weight Norm)")
                else:
                    rec["accepted"] = True
                    rec["status_reason"] = "VALIDATED"
                    self.blockchain.record_validation_result(
                        rec["update_id"], True, True, "VALIDATED"
                    )
                    if self.db is not None:
                        self.db.record_model_update(rec)
                    accepted_weights.append(cand["weights"])
                    accepted_counts.append(cand["sample_count"])

                results.append(rec)

        # Step 10: Aggregate only validated updates
        if accepted_weights:
            total = sum(accepted_counts)
            new_global_weights = [
                sum(w[layer] * (n / total) for w, n in zip(accepted_weights, accepted_counts))
                for layer in range(len(global_weights))
            ]
        else:
            new_global_weights = global_weights

        self.eval_model.set_weights(new_global_weights)
        test_acc, test_f1 = evaluate_model(self.eval_model, self.X_test, self.y_test)
        acc_pct = round(test_acc * 100.0, 2)
        f1_pct = round(test_f1 * 100.0, 2)

        os.makedirs(config.MODELS_DIR, exist_ok=True)
        self.eval_model.save(os.path.join(config.MODELS_DIR, "global_model.keras"))
        global_bytes = serialize_weights(new_global_weights)
        global_cid = self.ipfs.upload_bytes(
            global_bytes, filename=f"global_round_{round_num}.npz"
        )
        global_sha = compute_sha256_bytes(global_bytes)

        accepted_count = sum(1 for r in results if r["accepted"])
        rejected_count = len(results) - accepted_count

        global_tx = self.blockchain.record_global_model(
            round_num=round_num,
            ipfs_cid=global_cid,
            sha256_bytes=global_sha,
            accepted_count=accepted_count,
            rejected_count=rejected_count,
            accuracy_pct=acc_pct,
            f1_pct=f1_pct,
        )

        round_summary = {
            "round": round_num,
            "global_cid": global_cid,
            "global_sha256": global_sha.hex(),
            "tx_hash": global_tx,
            "accepted_count": accepted_count,
            "rejected_count": rejected_count,
            "global_accuracy": acc_pct,
            "global_f1": f1_pct,
        }
        if self.db is not None:
            self.db.record_fl_round(round_summary)

        return {
            "global_weights": new_global_weights,
            "round_summary": round_summary,
            "update_results": results,
        }

    def validate_and_merge_external_update(
        self,
        round_num: int,
        submission: Dict[str, Any],
        global_weights: List[np.ndarray],
    ) -> Dict[str, Any]:
        """
        Verify and validate a single real physical device's FedProx submission:
          - Verifies registration, ECDSA signature, and IPFS SHA-256 integrity
          - Evaluates holdout validation accuracy & compares against global baseline
          - If valid, smoothly merges weights into the global model and logs on-chain
        """
        self.eval_model.set_weights(global_weights)
        baseline_val_acc, _ = evaluate_model(self.eval_model, self.X_val, self.y_val)

        upd = self.blockchain.get_update(submission["updateId"])
        device_id = upd["deviceId"]
        dev = self.blockchain.get_device(device_id)
        flat_global = _flatten_weights(global_weights)

        rec: Dict[str, Any] = {
            "update_id": submission["updateId"],
            "round": round_num,
            "device_id": device_id,
            "ipfs_cid": upd["ipfsCid"],
            "sha256_hash": upd["sha256Hash"],
            "tx_hash": submission.get("txHash", ""),
            "verified": False,
            "accepted": False,
            "status_reason": "UNKNOWN",
            "val_accuracy": 0.0,
            "cosine_similarity": 1.0,
            "norm_ratio": 1.0,
        }

        if not dev["isRegistered"] or dev["deviceAddress"] != upd["submitter"]:
            rec["status_reason"] = "UNREGISTERED_OR_SPOOFED_DEVICE"
            self._finalize_rejection(rec, "Device Identity Spoofing")
            return self._finish_external_round(round_num, rec, global_weights, False)

        if not verify_signature(dev["publicKeyPem"], upd["sha256Bytes"], upd["signatureBytes"]):
            rec["status_reason"] = "INVALID_SIGNATURE"
            self._finalize_rejection(rec, "Invalid Digital Signature")
            return self._finish_external_round(round_num, rec, global_weights, False)

        raw_bytes = self.ipfs.download_bytes(upd["ipfsCid"])
        if compute_sha256_bytes(raw_bytes) != upd["sha256Bytes"]:
            rec["status_reason"] = "HASH_MISMATCH_TAMPERED"
            self._finalize_rejection(rec, "Tampered Model Weights (SHA-256 Mismatch)")
            return self._finish_external_round(round_num, rec, global_weights, False)

        rec["verified"] = True
        try:
            local_weights = deserialize_weights(raw_bytes)
        except Exception:
            rec["status_reason"] = "CORRUPT_WEIGHT_PAYLOAD"
            self._finalize_rejection(rec, "Corrupt Model Weight Payload")
            return self._finish_external_round(round_num, rec, global_weights, False)

        if len(local_weights) != len(global_weights) or any(
            not np.all(np.isfinite(w)) or w.shape != g.shape
            for w, g in zip(local_weights, global_weights)
        ):
            rec["status_reason"] = "POISONED_NAN_OR_SHAPE_MISMATCH"
            self._finalize_rejection(rec, "Model Poisoning (Invalid/NaN Weights)")
            return self._finish_external_round(round_num, rec, global_weights, False)

        self.eval_model.set_weights(local_weights)
        val_acc, _ = evaluate_model(self.eval_model, self.X_val, self.y_val)
        rec["val_accuracy"] = round(val_acc * 100.0, 2)

        delta = _flatten_weights(local_weights) - flat_global
        delta_norm = float(np.linalg.norm(delta))
        global_norm = max(float(np.linalg.norm(flat_global)), 1e-8)
        rec["norm_ratio"] = round(delta_norm / global_norm, 4)

        min_gate = max(0.25, baseline_val_acc - 0.25) if baseline_val_acc >= 0.50 else 0.22
        if val_acc < min_gate:
            rec["status_reason"] = "POISONED_LOW_ACCURACY"
            self._finalize_rejection(rec, "Model Poisoning (External Device Accuracy Drop)")
            return self._finish_external_round(round_num, rec, global_weights, False)

        if (delta_norm / global_norm) > 2.5:
            rec["status_reason"] = "POISONED_NORM_ANOMALY"
            self._finalize_rejection(rec, "Model Poisoning (Abnormal Weight Deviation)")
            return self._finish_external_round(round_num, rec, global_weights, False)

        sample_count = max(1, int(submission.get("sampleCount", 200)))
        alpha = min(0.35, sample_count / (1000.0 + sample_count))
        new_global = [
            (1.0 - alpha) * g + alpha * w for g, w in zip(global_weights, local_weights)
        ]

        # Post-merge safety gate: never allow an external update to degrade global accuracy
        self.eval_model.set_weights(new_global)
        merged_val_acc, _ = evaluate_model(self.eval_model, self.X_val, self.y_val)
        if baseline_val_acc >= 0.50 and merged_val_acc < (baseline_val_acc - 0.10):
            rec["status_reason"] = "POISONED_DEGRADES_GLOBAL_MODEL"
            self._finalize_rejection(rec, "Model Poisoning (Degrades Global Accuracy)")
            return self._finish_external_round(round_num, rec, global_weights, False)

        rec["accepted"] = True
        rec["status_reason"] = "VALIDATED"
        self.blockchain.record_validation_result(rec["update_id"], True, True, "VALIDATED")
        if self.db is not None:
            self.db.record_model_update(rec)
        return self._finish_external_round(round_num, rec, new_global, True)

    def _finish_external_round(
        self,
        round_num: int,
        rec: Dict[str, Any],
        new_global_weights: List[np.ndarray],
        accepted: bool,
    ) -> Dict[str, Any]:
        self.eval_model.set_weights(new_global_weights)
        test_acc, test_f1 = evaluate_model(self.eval_model, self.X_test, self.y_test)
        acc_pct = round(test_acc * 100.0, 2)
        f1_pct = round(test_f1 * 100.0, 2)

        os.makedirs(config.MODELS_DIR, exist_ok=True)
        self.eval_model.save(os.path.join(config.MODELS_DIR, "global_model.keras"))
        global_bytes = serialize_weights(new_global_weights)
        global_cid = self.ipfs.upload_bytes(
            global_bytes, filename=f"global_round_{round_num}.npz"
        )
        global_sha = compute_sha256_bytes(global_bytes)

        global_tx = self.blockchain.record_global_model(
            round_num=round_num,
            ipfs_cid=global_cid,
            sha256_bytes=global_sha,
            accepted_count=1 if accepted else 0,
            rejected_count=0 if accepted else 1,
            accuracy_pct=acc_pct,
            f1_pct=f1_pct,
        )
        round_summary = {
            "round": round_num,
            "global_cid": global_cid,
            "global_sha256": global_sha.hex(),
            "tx_hash": global_tx,
            "accepted_count": 1 if accepted else 0,
            "rejected_count": 0 if accepted else 1,
            "global_accuracy": acc_pct,
            "global_f1": f1_pct,
        }
        if self.db is not None:
            self.db.record_fl_round(round_summary)
        return {
            "global_weights": new_global_weights,
            "round_summary": round_summary,
            "update_result": rec,
        }

    def _finalize_rejection(self, record: Dict[str, Any], threat_label: str) -> None:
        self.blockchain.record_validation_result(
            record["update_id"], record["verified"], False, record["status_reason"]
        )
        if self.db is not None:
            self.db.record_model_update(record)
            self.db.flag_device_threat(
                device_id=record["device_id"],
                threat_type=threat_label,
                severity="HIGH",
                risk_delta=50,
            )
            self.db.add_intrusion_alert(
                {
                    "device_id": record["device_id"],
                    "threat_type": threat_label,
                    "severity": "HIGH",
                    "confidence": 1.0,
                    "is_malicious": True,
                    "details": f"FL update #{record['update_id']} (round {record['round']}) rejected: {record['status_reason']}",
                }
            )
