from typing import Any, Dict, List

import numpy as np

from blockchain.contract_manager import BlockchainManager
from blockchain.crypto_utils import compute_sha256_bytes, sign_hash
from fl_engine.model import serialize_weights
from ipfs_client.ipfs_store import IPFSClient


def submit_local_update(
    device_id: str,
    round_num: int,
    weights: List[np.ndarray],
    private_key_pem: str,
    device_account: str,
    ipfs: IPFSClient,
    blockchain: BlockchainManager,
    tamper_bytes: bytes = None,
) -> Dict[str, Any]:
    """
    Execute Module 3 (Steps 4-7):
      4. Store serialized weights in IPFS -> CID
      5. Compute SHA-256 hash of weights
      6. Sign SHA-256 digest using device's ECDSA private key
      7. Submit (CID, SHA-256 hash, Signature) to smart contract
    `tamper_bytes` is optional for attack simulation tests (uploads altered weights
    while submitting original or mismatched hash/signature).
    """
    weight_bytes = serialize_weights(weights)
    sha256_bytes = compute_sha256_bytes(weight_bytes)
    signature = sign_hash(private_key_pem, sha256_bytes)

    payload_to_upload = tamper_bytes if tamper_bytes is not None else weight_bytes
    cid = ipfs.upload_bytes(
        payload_to_upload, filename=f"{device_id}_round_{round_num}.npz"
    )

    tx_info = blockchain.submit_model_update(
        device_id=device_id,
        round_num=round_num,
        ipfs_cid=cid,
        sha256_bytes=sha256_bytes,
        signature=signature,
        device_account=device_account,
    )

    return {
        "deviceId": device_id,
        "round": round_num,
        "ipfsCid": cid,
        "sha256Hex": sha256_bytes.hex(),
        "signatureHex": signature.hex(),
        "sizeBytes": len(payload_to_upload),
        "updateId": tx_info["updateId"],
        "txHash": tx_info["txHash"],
        "blockNumber": tx_info["blockNumber"],
    }
