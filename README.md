# Blockchain-Based Secure Model Validation and Real-Time Monitoring for IoT Networks

An end-to-end Federated Learning (FedProx) Intrusion Detection System secured by Ethereum Smart Contracts (Ganache), IPFS off-chain storage, ECDSA digital signatures, SHA-256 integrity verification, poisoning-attack defenses, MongoDB logging, and a real-time Chart.js monitoring dashboard.

## Quick Start
Ensure the MongoDB Windows service is running (`127.0.0.1:27017`), then run:

```powershell
.\.venv\Scripts\python.exe run_project.py
```

Open **http://127.0.0.1:5000** in your browser.

---

## 1. Using Your Real CICIoT2023 CSV Dataset
1. Copy one or more **CICIoT2023** `.csv` files (e.g., `part-00000-*.csv`) into:
   `c:\Users\kavin\OneDrive\Desktop\iot-fl-blockchain-ids\data\`
2. Either restart `run_project.py` or click **"Reload CSV & Retrain"** directly on the dashboard.
3. The loader (`fl_engine/dataset.py`) automatically reads all numeric CICIoT2023 feature columns (e.g., 46 features), maps all 34 official CICIoT2023 labels into the 5 smart-device threat categories (`Benign`, `Data_Exfiltration_Malware`, `Botnet_Malware`, `DDoS_Flood`, `Recon_PortScan`), partitions them Non-IID across devices, and trains the FedProx model on your real CSV data.

---

## 2. Connecting Real Physical Smart Devices (Raspberry Pi / Edge / LAN)
The Flask server binds to `0.0.0.0:5000` so any device on your Wi-Fi/LAN can connect using your PC's LAN URL (displayed at the top of the dashboard's **Connect Physical Smart Devices** panel).

1. **Register on the Dashboard (or automatically via `/api/ingest`):**
   Enter your physical device's `Device ID`, `Type`, and `Location` in the dashboard and click **Register Physical Device** (which registers its ECDSA public key on Ethereum `ModelRegistry.sol` and MongoDB).
2. **Run the Physical Device Agent on the Device:**
   Copy `physical_device_agent.py` to your physical device (requires only `pip install requests`):
   ```bash
   # Live network monitoring from the physical device
   python physical_device_agent.py --server http://<PC_LAN_IP>:5000 --device-id pi_camera_01 --mode live

   # Test data-theft malware detection from the physical device
   python physical_device_agent.py --server http://<PC_LAN_IP>:5000 --device-id pi_camera_01 --mode demo-theft

   # Replay real CICIoT2023 CSV rows from the physical device
   python physical_device_agent.py --server http://<PC_LAN_IP>:5000 --device-id pi_camera_01 --mode replay-csv --csv part-00000.csv

   # Train FedProx locally ON the physical device (requires: pip install requests numpy cryptography)
   python physical_device_agent.py --server http://<PC_LAN_IP>:5000 --device-id pi_camera_01 --mode fl-train
   ```
3. **Or Send Custom JSON Directly to `/api/ingest`:**
   `POST http://<PC_LAN_IP>:5000/api/ingest` accepts either:
   - Full CICIoT2023 feature array/dict (`features: [...]` or `features: {"flow_duration": ..., ...}`), OR
   - Lightweight counters (`features: {"bytes_sent": 500000, "bytes_recv": 400, "packet_count": 450, "duration_sec": 2.0, "psh_flag": 1}`).
