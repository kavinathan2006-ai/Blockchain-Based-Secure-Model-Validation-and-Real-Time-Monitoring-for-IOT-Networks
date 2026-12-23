import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import numpy as np

import config
from blockchain.contract_manager import BlockchainManager
from blockchain.crypto_utils import (
    compute_sha256_bytes,
    load_or_create_device_keys,
    verify_signature,
)
from fl_engine.model import build_ids_model, deserialize_weights
from fl_engine.secure_submitter import submit_local_update
from ipfs_client.ipfs_store import IPFSClient


def main():
    print("[1/4] Verifying IPFS and Ganache connections...")
    ipfs = IPFSClient()
    assert ipfs.is_alive(), "IPFS daemon is not reachable on 5001"
    bc = BlockchainManager()
    addr = bc.deploy_or_load(force_deploy=True)
    print(f"  -> IPFS alive; ModelRegistry deployed at {addr}")

    print("[2/4] Registering smart_camera_01 and building sample IDS weights...")
    priv, pub = load_or_create_device_keys("smart_camera_01", config.KEYS_DIR)
    bc.register_device("smart_camera_01", pub, bc.accounts[1])
    model = build_ids_model(24, 5)
    weights = model.get_weights()

    print("[3/4] Uploading weights to IPFS, hashing, signing, and submitting on-chain...")
    res = submit_local_update(
        device_id="smart_camera_01",
        round_num=1,
        weights=weights,
        private_key_pem=priv,
        device_account=bc.accounts[1],
        ipfs=ipfs,
        blockchain=bc,
    )
    print(f"  -> CID: {res['ipfsCid']} | Size: {res['sizeBytes']} B | updateId: {res['updateId']}")

    print("[4/4] Fetching from IPFS and verifying SHA-256 + ECDSA signature...")
    upd = bc.get_update(res["updateId"])
    dev = bc.get_device("smart_camera_01")
    fetched_bytes = ipfs.download_bytes(upd["ipfsCid"])
    fetched_hash = compute_sha256_bytes(fetched_bytes)
    assert fetched_hash == upd["sha256Bytes"], "SHA-256 hash mismatch after IPFS download!"
    assert verify_signature(dev["publicKeyPem"], fetched_hash, upd["signatureBytes"]), "ECDSA signature invalid!"
    restored = deserialize_weights(fetched_bytes)
    assert all(np.allclose(a, b) for a, b in zip(weights, restored)), "Deserialized weights mismatch!"
    print("  -> IPFS download + SHA-256 + ECDSA signature + weights round-trip verified!")
    print("PHASE 4 TEST PASSED SUCCESSFULLY!")


if __name__ == "__main__":
    main()
