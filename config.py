import os

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

# Blockchain (Ganache)
GANACHE_RPC_URL = os.getenv("GANACHE_RPC_URL", "http://127.0.0.1:8545")
CHAIN_ID = int(os.getenv("CHAIN_ID", "1337"))
CONTRACT_ARTIFACTS_PATH = os.path.join(BASE_DIR, "contracts", "build", "ModelRegistry.json")

# IPFS (Kubo HTTP RPC API)
IPFS_API_URL = os.getenv("IPFS_API_URL", "http://127.0.0.1:5001/api/v0")

# MongoDB
MONGO_URI = os.getenv("MONGO_URI", "mongodb://127.0.0.1:27017")
MONGO_DB_NAME = os.getenv("MONGO_DB_NAME", "iot_fl_blockchain_ids")

# Federated Learning (FedProx)
NUM_CLIENTS = int(os.getenv("NUM_CLIENTS", "5"))
NUM_ROUNDS = int(os.getenv("NUM_ROUNDS", "5"))
LOCAL_EPOCHS = int(os.getenv("LOCAL_EPOCHS", "4"))
BATCH_SIZE = int(os.getenv("BATCH_SIZE", "64"))
LEARNING_RATE = float(os.getenv("LEARNING_RATE", "0.003"))
FEDPROX_MU = float(os.getenv("FEDPROX_MU", "0.01"))

# Model Validation Thresholds (calibrated for Non-IID FedProx updates)
MIN_VALIDATION_ACCURACY = float(os.getenv("MIN_VALIDATION_ACCURACY", "0.35"))
MIN_COSINE_SIMILARITY = float(os.getenv("MIN_COSINE_SIMILARITY", "0.0"))
MAX_WEIGHT_NORM_RATIO = float(os.getenv("MAX_WEIGHT_NORM_RATIO", "3.0"))

# Paths
DATA_DIR = os.path.join(BASE_DIR, "data")
KEYS_DIR = os.path.join(BASE_DIR, "data", "device_keys")
MODELS_DIR = os.path.join(BASE_DIR, "data", "models")

# Dataset
MAX_CSV_ROWS = int(os.getenv("MAX_CSV_ROWS", "25000"))

# Flask Backend (0.0.0.0 allows physical smart devices on LAN/Wi-Fi to connect)
FLASK_HOST = os.getenv("FLASK_HOST", "0.0.0.0")
FLASK_PORT = int(os.getenv("FLASK_PORT", "5000"))
