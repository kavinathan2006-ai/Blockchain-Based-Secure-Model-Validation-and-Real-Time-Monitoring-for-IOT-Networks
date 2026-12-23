import json
import os
from typing import Any, Dict, List, Optional

import solcx
from web3 import Web3

import config


SOLC_VERSION = "0.8.20"
CONTRACT_SOURCE_PATH = os.path.join(config.BASE_DIR, "contracts", "ModelRegistry.sol")
LOCAL_SOLC_BINARY = os.path.join(
    config.BASE_DIR, ".tools", "solcx", f"solc-v{SOLC_VERSION}", "solc.exe"
)


def compile_contract(
    source_path: str = CONTRACT_SOURCE_PATH,
    artifact_path: str = config.CONTRACT_ARTIFACTS_PATH,
) -> Dict[str, Any]:
    """Compile ModelRegistry.sol and write ABI + bytecode artifact JSON."""
    with open(source_path, "r", encoding="utf-8") as f:
        source_code = f.read()

    compile_kwargs: Dict[str, Any] = {}
    if os.path.exists(LOCAL_SOLC_BINARY):
        compile_kwargs["solc_binary"] = LOCAL_SOLC_BINARY
    else:
        solcx.set_solc_version(SOLC_VERSION)
        compile_kwargs["solc_version"] = SOLC_VERSION

    compiled = solcx.compile_standard(
        {
            "language": "Solidity",
            "sources": {"ModelRegistry.sol": {"content": source_code}},
            "settings": {
                "optimizer": {"enabled": True, "runs": 200},
                "outputSelection": {
                    "*": {"*": ["abi", "metadata", "evm.bytecode", "evm.sourceMap"]}
                },
            },
        },
        **compile_kwargs,
    )

    contract_data = compiled["contracts"]["ModelRegistry.sol"]["ModelRegistry"]
    artifact = {
        "contractName": "ModelRegistry",
        "abi": contract_data["abi"],
        "bytecode": contract_data["evm"]["bytecode"]["object"],
    }

    os.makedirs(os.path.dirname(artifact_path), exist_ok=True)
    with open(artifact_path, "w", encoding="utf-8") as f:
        json.dump(artifact, f, indent=2)

    return artifact


class BlockchainManager:
    """Wrapper for deploying and interacting with ModelRegistry on Ganache."""

    def __init__(self, rpc_url: Optional[str] = None, artifact_path: Optional[str] = None):
        self.rpc_url = rpc_url or config.GANACHE_RPC_URL
        self.artifact_path = artifact_path or config.CONTRACT_ARTIFACTS_PATH
        self.w3 = Web3(Web3.HTTPProvider(self.rpc_url))
        if not self.w3.is_connected():
            raise ConnectionError(f"Cannot connect to Ganache at {self.rpc_url}")

        self.accounts: List[str] = list(self.w3.eth.accounts)
        if not self.accounts:
            raise RuntimeError("No Ethereum accounts available on Ganache node")

        self.owner_account = self.accounts[0]
        self.contract = None
        self.contract_address: Optional[str] = None
        self.abi: Optional[List[Dict[str, Any]]] = None

    def deploy_or_load(self, force_deploy: bool = False) -> str:
        """Load existing deployed contract if valid on-chain, else compile and deploy."""
        if not force_deploy and os.path.exists(self.artifact_path):
            with open(self.artifact_path, "r", encoding="utf-8") as f:
                artifact = json.load(f)
            address = artifact.get("address")
            abi = artifact.get("abi")
            if address and abi and self.w3.eth.get_code(address):
                self.abi = abi
                self.contract_address = address
                self.contract = self.w3.eth.contract(address=address, abi=abi)
                return address

        artifact = compile_contract(artifact_path=self.artifact_path)
        self.abi = artifact["abi"]
        contract_factory = self.w3.eth.contract(abi=self.abi, bytecode=artifact["bytecode"])
        tx_hash = contract_factory.constructor().transact({"from": self.owner_account})
        receipt = self.w3.eth.wait_for_transaction_receipt(tx_hash)

        self.contract_address = receipt.contractAddress
        self.contract = self.w3.eth.contract(address=self.contract_address, abi=self.abi)

        artifact["address"] = self.contract_address
        artifact["owner"] = self.owner_account
        artifact["deployTxHash"] = tx_hash.hex()
        with open(self.artifact_path, "w", encoding="utf-8") as f:
            json.dump(artifact, f, indent=2)

        return self.contract_address

    def _require_contract(self):
        if self.contract is None:
            raise RuntimeError("Contract not deployed or loaded. Call deploy_or_load() first.")

    def register_device(self, device_id: str, public_key_pem: str, device_account: str) -> str:
        """Register an IoT device one time with its public key on-chain."""
        self._require_contract()
        tx_hash = self.contract.functions.registerDevice(device_id, public_key_pem).transact(
            {"from": device_account}
        )
        self.w3.eth.wait_for_transaction_receipt(tx_hash)
        return tx_hash.hex()

    def is_device_registered(self, device_id: str) -> bool:
        self._require_contract()
        return self.contract.functions.isDeviceRegistered(device_id).call()

    def get_device(self, device_id: str) -> Dict[str, Any]:
        self._require_contract()
        res = self.contract.functions.getDevice(device_id).call()
        return {
            "deviceId": res[0],
            "deviceAddress": res[1],
            "publicKeyPem": res[2],
            "isRegistered": res[3],
            "registeredAt": res[4],
        }

    def get_all_devices(self) -> List[Dict[str, Any]]:
        self._require_contract()
        ids = self.contract.functions.getRegisteredDeviceIds().call()
        return [self.get_device(dev_id) for dev_id in ids]

    def submit_model_update(
        self,
        device_id: str,
        round_num: int,
        ipfs_cid: str,
        sha256_bytes: bytes,
        signature: bytes,
        device_account: str,
    ) -> Dict[str, Any]:
        """Submit model update metadata (CID, SHA-256 hash, ECDSA signature) on-chain."""
        self._require_contract()
        if len(sha256_bytes) != 32:
            raise ValueError("sha256_bytes must be exactly 32 bytes")

        tx_hash = self.contract.functions.submitModelUpdate(
            device_id, round_num, ipfs_cid, sha256_bytes, signature
        ).transact({"from": device_account})
        receipt = self.w3.eth.wait_for_transaction_receipt(tx_hash)

        logs = self.contract.events.ModelUpdateSubmitted().process_receipt(receipt)
        update_id = logs[0]["args"]["updateId"] if logs else None
        return {"updateId": update_id, "txHash": tx_hash.hex(), "blockNumber": receipt.blockNumber}

    def record_validation_result(
        self, update_id: int, verified: bool, accepted: bool, status_reason: str
    ) -> str:
        """Record aggregator's verification and quality validation decision on-chain."""
        self._require_contract()
        tx_hash = self.contract.functions.recordValidationResult(
            update_id, verified, accepted, status_reason
        ).transact({"from": self.owner_account})
        self.w3.eth.wait_for_transaction_receipt(tx_hash)
        return tx_hash.hex()

    def record_global_model(
        self,
        round_num: int,
        ipfs_cid: str,
        sha256_bytes: bytes,
        accepted_count: int,
        rejected_count: int,
        accuracy_pct: float,
        f1_pct: float,
    ) -> str:
        """Record aggregated global model round metrics and CID on-chain."""
        self._require_contract()
        accuracy_bps = int(round(accuracy_pct * 100))
        f1_bps = int(round(f1_pct * 100))
        tx_hash = self.contract.functions.recordGlobalModel(
            round_num,
            ipfs_cid,
            sha256_bytes,
            accepted_count,
            rejected_count,
            accuracy_bps,
            f1_bps,
        ).transact({"from": self.owner_account})
        self.w3.eth.wait_for_transaction_receipt(tx_hash)
        return tx_hash.hex()

    def get_update(self, update_id: int) -> Dict[str, Any]:
        self._require_contract()
        res = self.contract.functions.getUpdate(update_id).call()
        return {
            "updateId": res[0],
            "deviceId": res[1],
            "submitter": res[2],
            "round": res[3],
            "ipfsCid": res[4],
            "sha256Hash": res[5].hex(),
            "signatureHex": res[6].hex(),
            "signatureBytes": bytes(res[6]),
            "sha256Bytes": bytes(res[5]),
            "timestamp": res[7],
            "validated": res[8],
            "verified": res[9],
            "accepted": res[10],
            "statusReason": res[11],
        }

    def get_all_updates(self) -> List[Dict[str, Any]]:
        self._require_contract()
        count = self.contract.functions.getUpdatesCount().call()
        return [self.get_update(i) for i in range(count)]

    def get_all_global_models(self) -> List[Dict[str, Any]]:
        self._require_contract()
        count = self.contract.functions.getGlobalRoundsCount().call()
        models = []
        for i in range(count):
            res = self.contract.functions.getGlobalModel(i).call()
            models.append(
                {
                    "round": res[0],
                    "ipfsCid": res[1],
                    "sha256Hash": res[2].hex(),
                    "acceptedCount": res[3],
                    "rejectedCount": res[4],
                    "accuracy": res[5] / 100.0,
                    "f1Score": res[6] / 100.0,
                    "timestamp": res[7],
                }
            )
        return models
