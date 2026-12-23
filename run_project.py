"""
One-command launcher for the complete IoT Blockchain-Secured FL & Real-Time Threat Monitor:
  1. Loads ML/FL modules cleanly before launching background daemons
  2. Verifies MongoDB is running on :27017
  3. Starts Ganache local Ethereum node on :8545
  4. Ensures IPFS Kubo daemon is initialized outside OneDrive and running on :5001
  5. Bootstraps ModelRegistry.sol, registers smart devices, runs Round 1 if needed,
     and launches the Flask + Chart.js dashboard on http://127.0.0.1:5000
"""
import os
import subprocess
import sys
import time

import requests
from pymongo import MongoClient

import config
print("[INIT] Loading TensorFlow, Flower FL, and Web3 modules...", flush=True)
from backend.app import create_app


def ensure_ipfs_repo(ipfs_exe: str, repo_dir: str) -> None:
    env = os.environ.copy()
    env["IPFS_PATH"] = repo_dir
    if not os.path.exists(os.path.join(repo_dir, "config")):
        os.makedirs(repo_dir, exist_ok=True)
        subprocess.run([ipfs_exe, "init", "--profile=test"], env=env, check=True)
    subprocess.run(
        [ipfs_exe, "config", "Addresses.API", "/ip4/127.0.0.1/tcp/5001"],
        env=env,
        check=True,
    )
    subprocess.run(
        [ipfs_exe, "config", "Addresses.Gateway", "/ip4/127.0.0.1/tcp/8080"],
        env=env,
        check=True,
    )


def is_ganache_up() -> bool:
    try:
        r = requests.post(
            config.GANACHE_RPC_URL,
            json={"jsonrpc": "2.0", "method": "eth_chainId", "params": [], "id": 1},
            timeout=1,
        )
        return r.status_code == 200
    except Exception:
        return False


def is_ipfs_up() -> bool:
    try:
        return requests.post(f"{config.IPFS_API_URL}/id", timeout=1).status_code == 200
    except Exception:
        return False


def main():
    procs = []
    fresh_ganache = False
    try:
        # 1. Verify MongoDB
        try:
            MongoClient(config.MONGO_URI, serverSelectionTimeoutMS=2000).admin.command("ping")
            print("[OK] MongoDB reachable at", config.MONGO_URI, flush=True)
        except Exception as exc:
            print("[ERROR] MongoDB is not running on 127.0.0.1:27017:", exc, flush=True)
            print("        Start the MongoDB Windows service or run mongod.exe first.", flush=True)
            sys.exit(1)

        # 2. Start Ganache if not already running (persist chain state in %LOCALAPPDATA%)
        if not is_ganache_up():
            ganache_js = os.path.expandvars(r"%APPDATA%\npm\node_modules\ganache\dist\node\cli.js")
            ganache_db = os.path.join(
                os.environ.get("LOCALAPPDATA", os.path.expanduser("~")),
                "iot_fl_ganache_db",
            )
            os.makedirs(ganache_db, exist_ok=True)
            fresh_ganache = len(os.listdir(ganache_db)) == 0
            print("[START] Launching Ganache on 127.0.0.1:8545...", flush=True)
            g = subprocess.Popen(
                [
                    "node",
                    ganache_js,
                    "--port",
                    "8545",
                    "--chain.chainId",
                    "1337",
                    "--accounts",
                    "10",
                    "--database.dbPath",
                    ganache_db,
                    "--deterministic",
                    "--quiet",
                ],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            procs.append(g)
            for _ in range(40):
                if is_ganache_up():
                    break
                time.sleep(0.5)
            else:
                raise RuntimeError("Ganache failed to start on " + config.GANACHE_RPC_URL)
        print("[OK] Ganache reachable at", config.GANACHE_RPC_URL, flush=True)

        # 3. Start IPFS Kubo if not already running
        if not is_ipfs_up():
            ipfs_exe = os.path.join(config.BASE_DIR, ".tools", "kubo", "ipfs.exe")
            repo_dir = os.path.join(
                os.environ.get("LOCALAPPDATA", os.path.expanduser("~")), "iot_fl_ipfs_repo"
            )
            ensure_ipfs_repo(ipfs_exe, repo_dir)
            env = os.environ.copy()
            env["IPFS_PATH"] = repo_dir
            print("[START] Launching IPFS Kubo daemon on 127.0.0.1:5001...", flush=True)
            ip = subprocess.Popen(
                [ipfs_exe, "daemon", "--offline"],
                env=env,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            procs.append(ip)
            for _ in range(40):
                if is_ipfs_up():
                    break
                time.sleep(0.5)
            else:
                raise RuntimeError("IPFS daemon failed to start on " + config.IPFS_API_URL)
        print("[OK] IPFS reachable at", config.IPFS_API_URL, flush=True)

        # 4. Launch Flask backend + dashboard
        print(
            "[START] Bootstrapping FL + Blockchain + Dashboard at http://127.0.0.1:5000 ...",
            flush=True,
        )
        app = create_app(bootstrap_fl=True)
        if fresh_ganache:
            from backend.db import DatabaseStore
            # Keep initial bootstrap state synchronized with fresh Ganache DB
            _ = DatabaseStore()
        app.run(host=config.FLASK_HOST, port=config.FLASK_PORT, debug=False)
    finally:
        for p in procs:
            p.kill()
            p.wait()


if __name__ == "__main__":
    main()
