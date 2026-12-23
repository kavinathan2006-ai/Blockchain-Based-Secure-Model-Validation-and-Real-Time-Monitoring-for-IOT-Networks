import base64
import threading
from typing import Any, Dict, List, Optional

import config
from backend.db import DatabaseStore
from blockchain.contract_manager import BlockchainManager
from blockchain.crypto_utils import compute_sha256_bytes, load_or_create_device_keys
from fl_engine.aggregator import SecureAggregator
from fl_engine.dataset import DEFAULT_DEVICES, prepare_federated_data
from fl_engine.fedprox_client import IoTFedProxClient
from fl_engine.model import build_ids_model, serialize_weights
from fl_engine.secure_submitter import submit_local_update
from ipfs_client.ipfs_store import IPFSClient


class FLOrchestrator:
    """Coordinates device registration, FedProx FL rounds, and blockchain/IPFS validation."""

    def __init__(self, db: DatabaseStore):
        self.db = db
        self._lock = threading.Lock()
        self.initialized = False
        self.current_round = 0
        self.data: Optional[Dict[str, Any]] = None
        self.bc: Optional[BlockchainManager] = None
        self.ipfs: Optional[IPFSClient] = None
        self.aggregator: Optional[SecureAggregator] = None
        self.devices: List[Dict[str, Any]] = []
        self.global_weights = None

    def setup(self, reset_db: bool = False) -> Dict[str, Any]:
        """Connect to Ganache & IPFS, deploy/load ModelRegistry, and register smart devices."""
        with self._lock:
            if reset_db:
                self.db.reset_all()
                self.global_weights = None

            self.data = prepare_federated_data(num_clients=len(DEFAULT_DEVICES))
            self.bc = BlockchainManager()
            contract_addr = self.bc.deploy_or_load(force_deploy=reset_db)
            self.ipfs = IPFSClient()
            if not self.ipfs.is_alive():
                raise ConnectionError("IPFS daemon is not reachable on " + config.IPFS_API_URL)

            self.devices = []
            for idx, dev_meta in enumerate(DEFAULT_DEVICES):
                dev_id = str(dev_meta["device_id"])
                priv, pub = load_or_create_device_keys(dev_id, config.KEYS_DIR)
                acct = self.bc.accounts[idx + 1]
                reg_tx = ""
                if not self.bc.is_device_registered(dev_id):
                    reg_tx = self.bc.register_device(dev_id, pub, acct)
                else:
                    on_chain_dev = self.bc.get_device(dev_id)
                    acct = on_chain_dev["deviceAddress"]

                existing_db = self.db.db["devices"].find_one({"device_id": dev_id})
                if not existing_db:
                    self.db.upsert_device(
                        {
                            **dev_meta,
                            "eth_address": acct,
                            "public_key_pem": pub,
                            "registered_tx": reg_tx or "on-chain",
                        }
                    )

                client = IoTFedProxClient(
                    device_id=dev_id,
                    X_train=self.data["partitions"][idx][0],
                    y_train=self.data["partitions"][idx][1],
                    X_val=self.data["X_val"],
                    y_val=self.data["y_val"],
                    num_features=self.data["num_features"],
                    num_classes=self.data["num_classes"],
                )
                self.devices.append(
                    {"meta": dev_meta, "priv": priv, "acct": acct, "client": client}
                )

            if self.global_weights is None:
                model = build_ids_model(self.data["num_features"], self.data["num_classes"])
                self.global_weights = model.get_weights()

            self.aggregator = SecureAggregator(
                blockchain=self.bc,
                ipfs=self.ipfs,
                db=self.db,
                num_features=self.data["num_features"],
                num_classes=self.data["num_classes"],
                X_val=self.data["X_val"],
                y_val=self.data["y_val"],
                X_test=self.data["X_test"],
                y_test=self.data["y_test"],
            )

            existing_rounds = self.bc.get_all_global_models()
            self.current_round = len(existing_rounds)
            self.initialized = True
            return {
                "contract_address": contract_addr,
                "devices_registered": len(self.devices),
                "current_round": self.current_round,
                "dataset_source": self.data["source"],
                "num_features": self.data["num_features"],
                "num_samples": self.data["num_samples"],
            }

    def reload_dataset_and_retrain(self) -> Dict[str, Any]:
        """Reload dataset from data/ (e.g., newly added CICIoT2023 CSV) and run Round 1."""
        setup_info = self.setup(reset_db=True)
        round_info = self.run_round()
        return {"setup": setup_info, **round_info}

    def register_physical_device(
        self,
        device_id: str,
        device_type: str = "Physical Smart Device",
        location: str = "LAN / Field",
        ip_address: str = "",
        public_key_pem: Optional[str] = None,
    ) -> Dict[str, Any]:
        """
        Onboard a real physical IoT device onto the ModelRegistry smart contract
        and MongoDB fleet so its real-time telemetry is monitored and auditable.
        """
        if not self.initialized:
            self.setup(reset_db=False)

        with self._lock:
            priv, default_pub = load_or_create_device_keys(device_id, config.KEYS_DIR)
            pub = public_key_pem or default_pub

            # Pick an unused Ganache account slot, or fall back to deterministic slot
            used_count = len(self.db.get_devices())
            acct_idx = (used_count % (len(self.bc.accounts) - 1)) + 1
            acct = self.bc.accounts[acct_idx]

            reg_tx = "already-registered"
            if not self.bc.is_device_registered(device_id):
                reg_tx = self.bc.register_device(device_id, pub, acct)
            else:
                on_chain = self.bc.get_device(device_id)
                acct = on_chain["deviceAddress"]

            device_doc = {
                "device_id": device_id,
                "device_type": device_type,
                "location": location,
                "ip_address": ip_address,
                "is_physical": True,
                "eth_address": acct,
                "public_key_pem": pub,
                "registered_tx": reg_tx,
            }
            self.db.upsert_device(device_doc)
            res = {
                "device_id": device_id,
                "device_type": device_type,
                "location": location,
                "ip_address": ip_address,
                "is_physical": True,
                "eth_address": acct,
                "registered_tx": reg_tx,
                "public_key_pem": pub,
            }
            if public_key_pem is None:
                res["private_key_pem"] = priv
            return res

    def get_global_model_package(self) -> Dict[str, Any]:
        """Return current global weights + scaler parameters for external IoT devices."""
        if not self.initialized:
            self.setup(reset_db=False)
        with self._lock:
            weights_bytes = serialize_weights(self.global_weights)
            scaler = self.data["scaler"]
            return {
                "round": self.current_round,
                "num_features": self.data["num_features"],
                "num_classes": self.data["num_classes"],
                "feature_names": self.data["feature_names"],
                "fedprox_mu": config.FEDPROX_MU,
                "local_epochs": config.LOCAL_EPOCHS,
                "learning_rate": config.LEARNING_RATE,
                "batch_size": config.BATCH_SIZE,
                "scaler_mean": scaler.mean_.tolist(),
                "scaler_scale": scaler.scale_.tolist(),
                "weights_b64": base64.b64encode(weights_bytes).decode("ascii"),
                "sha256_hex": compute_sha256_bytes(weights_bytes).hex(),
            }

    def process_external_update(
        self,
        device_id: str,
        weights_bytes: bytes,
        sha256_hex: str,
        signature_hex: str,
        sample_count: int = 200,
    ) -> Dict[str, Any]:
        """
        Accept locally trained FedProx weights from a real external physical IoT device,
        pin to IPFS, submit on-chain, verify signature & hash, validate quality, and merge.
        """
        if not self.initialized:
            self.setup(reset_db=False)

        with self._lock:
            if not self.bc.is_device_registered(device_id):
                raise ValueError(f"Device '{device_id}' is not registered on-chain. Register first.")

            on_chain_dev = self.bc.get_device(device_id)
            acct = on_chain_dev["deviceAddress"]

            self.current_round += 1
            rnd = self.current_round

            cid = self.ipfs.upload_bytes(
                weights_bytes, filename=f"{device_id}_ext_round_{rnd}.npz"
            )
            sha256_bytes = bytes.fromhex(sha256_hex)
            signature_bytes = bytes.fromhex(signature_hex)

            tx_info = self.bc.submit_model_update(
                device_id=device_id,
                round_num=rnd,
                ipfs_cid=cid,
                sha256_bytes=sha256_bytes,
                signature=signature_bytes,
                device_account=acct,
            )
            tx_info["sampleCount"] = sample_count

            result = self.aggregator.validate_and_merge_external_update(
                rnd, tx_info, self.global_weights
            )
            self.global_weights = result["global_weights"]
            return {
                "round_summary": result["round_summary"],
                "update_result": result["update_result"],
            }

    def run_device_fl_update(
        self,
        device_id: str,
        attack_type: str = "none",
    ) -> Dict[str, Any]:
        """
        Run a real FedProx training update for a single registered physical/mobile device:
        trains locally on a Non-IID shard, computes SHA-256, signs with ECDSA private key,
        pins weights to IPFS, submits on Ganache, and runs full key/hash/poisoning validation.
        """
        if not self.initialized:
            self.setup(reset_db=False)

        with self._lock:
            if not self.bc.is_device_registered(device_id):
                raise ValueError(f"Device '{device_id}' is not registered on-chain.")

            priv, _ = load_or_create_device_keys(device_id, config.KEYS_DIR)
            on_chain_dev = self.bc.get_device(device_id)
            acct = on_chain_dev["deviceAddress"]

            # Assign a deterministic Non-IID data shard for this device
            shard_idx = abs(hash(device_id)) % len(self.data["partitions"])
            X_local, y_local = self.data["partitions"][shard_idx]

            from fl_engine.model import build_ids_model, train_fedprox

            local_model = build_ids_model(
                self.data["num_features"], self.data["num_classes"]
            )
            train_fedprox(
                local_model,
                global_weights=self.global_weights,
                X_train=X_local,
                y_train=y_local,
                epochs=config.LOCAL_EPOCHS,
                mu=config.FEDPROX_MU,
            )
            w_new = local_model.get_weights()

            self.current_round += 1
            rnd = self.current_round

            if attack_type == "poison":
                w_new = [(-15.0 * (w - g)) + g for w, g in zip(w_new, self.global_weights)]
                tamper_bytes = None
            elif attack_type == "tamper":
                tamper_bytes = b"tampered_mobile_malicious_weights"
            else:
                tamper_bytes = None

            sub = submit_local_update(
                device_id=device_id,
                round_num=rnd,
                weights=w_new,
                private_key_pem=priv,
                device_account=acct,
                ipfs=self.ipfs,
                blockchain=self.bc,
                tamper_bytes=tamper_bytes,
            )
            sub["sampleCount"] = int(len(y_local))

            result = self.aggregator.validate_and_merge_external_update(
                rnd, sub, self.global_weights
            )
            self.global_weights = result["global_weights"]
            return {
                "round_summary": result["round_summary"],
                "update_result": result["update_result"],
            }

    def run_round(
        self,
        attack_device: Optional[str] = None,
        attack_type: str = "none",
    ) -> Dict[str, Any]:
        """Run one end-to-end FedProx -> IPFS -> Blockchain -> Validation round."""
        if not self.initialized:
            self.setup(reset_db=False)

        with self._lock:
            self.current_round += 1
            rnd = self.current_round
            submissions = []

            for dev in self.devices:
                dev_id = str(dev["meta"]["device_id"])
                w_new, n_samples, _ = dev["client"].fit(
                    self.global_weights, {"local_epochs": config.LOCAL_EPOCHS}
                )

                if attack_device == dev_id and attack_type == "tamper":
                    sub = submit_local_update(
                        dev_id,
                        rnd,
                        w_new,
                        dev["priv"],
                        dev["acct"],
                        self.ipfs,
                        self.bc,
                        tamper_bytes=b"tampered_malicious_payload",
                    )
                elif attack_device == dev_id and attack_type == "poison":
                    poisoned = [(-15.0 * (w - g)) + g for w, g in zip(w_new, self.global_weights)]
                    sub = submit_local_update(
                        dev_id, rnd, poisoned, dev["priv"], dev["acct"], self.ipfs, self.bc
                    )
                else:
                    sub = submit_local_update(
                        dev_id, rnd, w_new, dev["priv"], dev["acct"], self.ipfs, self.bc
                    )

                sub["sampleCount"] = n_samples
                submissions.append(sub)

            result = self.aggregator.verify_and_validate_round(
                rnd, submissions, self.global_weights
            )
            self.global_weights = result["global_weights"]
            return {
                "round_summary": result["round_summary"],
                "update_results": result["update_results"],
            }
