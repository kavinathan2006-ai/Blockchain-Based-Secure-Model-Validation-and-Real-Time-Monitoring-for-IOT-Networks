import requests

import config


class IPFSClient:
    """Lightweight client for IPFS Kubo HTTP RPC API (default port 5001)."""

    def __init__(self, api_url: str = config.IPFS_API_URL, timeout: int = 30):
        self.api_url = api_url.rstrip("/")
        self.timeout = timeout

    def is_alive(self) -> bool:
        try:
            resp = requests.post(f"{self.api_url}/id", timeout=5)
            return resp.status_code == 200
        except requests.RequestException:
            return False

    def upload_bytes(self, data: bytes, filename: str = "model_weights.npz") -> str:
        """Upload raw bytes to IPFS and return the resulting CID."""
        resp = requests.post(
            f"{self.api_url}/add",
            params={"pin": "true"},
            files={"file": (filename, data, "application/octet-stream")},
            timeout=self.timeout,
        )
        resp.raise_for_status()
        payload = resp.json()
        cid = payload.get("Hash")
        if not cid:
            raise RuntimeError(f"IPFS /add did not return a CID: {payload}")
        return cid

    def download_bytes(self, cid: str) -> bytes:
        """Retrieve raw bytes from IPFS by Content Identifier (CID)."""
        resp = requests.post(
            f"{self.api_url}/cat",
            params={"arg": cid},
            timeout=self.timeout,
        )
        resp.raise_for_status()
        return resp.content
