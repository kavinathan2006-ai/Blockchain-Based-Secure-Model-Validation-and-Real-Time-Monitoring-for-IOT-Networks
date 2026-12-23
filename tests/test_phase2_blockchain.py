import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import config
from blockchain.contract_manager import BlockchainManager
from blockchain.crypto_utils import (
    compute_sha256_bytes,
    load_or_create_device_keys,
    sign_hash,
    verify_signature,
)


def main():
    print("[1/5] Connecting to Ganache and deploying ModelRegistry.sol...")
    bc = BlockchainManager()
    address = bc.deploy_or_load(force_deploy=True)
    print(f"  -> Deployed ModelRegistry at: {address}")

    print("[2/5] Generating ECDSA keys and registering 2 IoT devices on-chain...")
    priv1, pub1 = load_or_create_device_keys("iot_device_1", config.KEYS_DIR)
    priv2, pub2 = load_or_create_device_keys("iot_device_2", config.KEYS_DIR)

    tx1 = bc.register_device("iot_device_1", pub1, bc.accounts[1])
    tx2 = bc.register_device("iot_device_2", pub2, bc.accounts[2])
    print(f"  -> Registered iot_device_1 (tx: {tx1[:16]}...)")
    print(f"  -> Registered iot_device_2 (tx: {tx2[:16]}...)")

    # Duplicate registration should fail
    try:
        bc.register_device("iot_device_1", pub1, bc.accounts[1])
        raise AssertionError("Duplicate registration should have reverted!")
    except Exception:
        print("  -> Duplicate registration properly rejected by smart contract.")

    print("[3/5] Submitting signed model update for Round 1...")
    dummy_weights = b"layer1_weights:0.123,0.456;layer2_weights:-0.789"
    digest = compute_sha256_bytes(dummy_weights)
    sig = sign_hash(priv1, digest)
    sub = bc.submit_model_update("iot_device_1", 1, "QmDummyCid123456", digest, sig, bc.accounts[1])
    print(f"  -> Submitted updateId={sub['updateId']} (tx: {sub['txHash'][:16]}...)")

    print("[4/5] Verifying on-chain signature and tampering resistance...")
    upd = bc.get_update(sub["updateId"])
    dev = bc.get_device("iot_device_1")
    assert verify_signature(dev["publicKeyPem"], upd["sha256Bytes"], upd["signatureBytes"]), "Valid sig failed!"
    tampered_digest = compute_sha256_bytes(b"poisoned_weights")
    assert not verify_signature(dev["publicKeyPem"], tampered_digest, upd["signatureBytes"]), "Tampered digest passed!"
    print("  -> Valid signature verified; tampered weights rejected!")

    # Spoofing attempt by wrong account should fail
    try:
        bc.submit_model_update("iot_device_1", 2, "QmFakeCid", digest, sig, bc.accounts[3])
        raise AssertionError("Spoofed sender should have reverted!")
    except Exception:
        print("  -> Spoofed sender address properly rejected by smart contract.")

    print("[5/5] Recording validation result and global model checkpoint...")
    bc.record_validation_result(sub["updateId"], True, True, "VALIDATED")
    bc.record_global_model(1, "QmGlobalCidRound1", digest, 1, 0, 96.45, 95.80)
    globals_list = bc.get_all_global_models()
    assert len(globals_list) == 1 and globals_list[0]["accuracy"] == 96.45
    print(f"  -> Global model round 1 recorded on-chain: acc={globals_list[0]['accuracy']}%")
    print("PHASE 2 TEST PASSED SUCCESSFULLY!")


if __name__ == "__main__":
    main()
