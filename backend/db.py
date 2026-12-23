from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from pymongo import DESCENDING, MongoClient
from pymongo.errors import PyMongoError

import config


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


class DatabaseStore:
    """MongoDB persistence layer for devices, FL rounds, model updates, and threat alerts."""

    def __init__(
        self,
        mongo_uri: Optional[str] = None,
        db_name: Optional[str] = None,
    ):
        self.mongo_uri = mongo_uri or config.MONGO_URI
        self.db_name = db_name or config.MONGO_DB_NAME
        self.client = MongoClient(self.mongo_uri, serverSelectionTimeoutMS=3000)
        # Verify connectivity eagerly so callers know MongoDB is live
        self.client.admin.command("ping")
        self.db = self.client[self.db_name]

    def reset_all(self) -> None:
        for name in ("devices", "fl_rounds", "model_updates", "intrusion_alerts", "traffic_logs"):
            self.db[name].delete_many({})

    def upsert_device(self, device_doc: Dict[str, Any]) -> None:
        doc = dict(device_doc)
        doc.setdefault("compromised", False)
        doc.setdefault("status", "HEALTHY")
        doc.setdefault("risk_score", 0)
        doc.setdefault("last_threat", "None")
        doc["updated_at"] = _utc_now()
        self.db["devices"].update_one(
            {"device_id": doc["device_id"]},
            {"$set": doc},
            upsert=True,
        )

    def flag_device_threat(
        self,
        device_id: str,
        threat_type: str,
        severity: str,
        risk_delta: int = 40,
        status: Optional[str] = None,
    ) -> None:
        existing = self.db["devices"].find_one({"device_id": device_id}) or {}
        new_risk = min(100, int(existing.get("risk_score", 0)) + risk_delta)
        derived_status = status or ("COMPROMISED" if new_risk >= 50 or severity in ("HIGH", "CRITICAL") else "SUSPICIOUS")
        self.db["devices"].update_one(
            {"device_id": device_id},
            {
                "$set": {
                    "compromised": derived_status == "COMPROMISED",
                    "status": derived_status,
                    "risk_score": new_risk,
                    "last_threat": threat_type,
                    "last_seen": _utc_now(),
                }
            },
            upsert=True,
        )

    def mark_device_healthy(self, device_id: str) -> None:
        self.db["devices"].update_one(
            {"device_id": device_id},
            {
                "$set": {
                    "compromised": False,
                    "status": "HEALTHY",
                    "risk_score": 0,
                    "last_threat": "None",
                    "last_seen": _utc_now(),
                }
            },
        )

    def get_devices(self) -> List[Dict[str, Any]]:
        return list(self.db["devices"].find({}, {"_id": 0}).sort("device_id", 1))

    def record_model_update(self, update_doc: Dict[str, Any]) -> None:
        doc = dict(update_doc)
        doc.setdefault("timestamp", _utc_now())
        self.db["model_updates"].update_one(
            {"update_id": doc["update_id"]}, {"$set": doc}, upsert=True
        )

    def get_model_updates(self, limit: int = 100) -> List[Dict[str, Any]]:
        return list(
            self.db["model_updates"].find({}, {"_id": 0}).sort("update_id", DESCENDING).limit(limit)
        )

    def record_fl_round(self, round_doc: Dict[str, Any]) -> None:
        doc = dict(round_doc)
        doc.setdefault("timestamp", _utc_now())
        self.db["fl_rounds"].update_one(
            {"round": doc["round"]}, {"$set": doc}, upsert=True
        )

    def get_fl_rounds(self) -> List[Dict[str, Any]]:
        return list(self.db["fl_rounds"].find({}, {"_id": 0}).sort("round", 1))

    def add_intrusion_alert(self, alert_doc: Dict[str, Any]) -> None:
        doc = dict(alert_doc)
        doc.setdefault("timestamp", _utc_now())
        self.db["intrusion_alerts"].insert_one(doc)

    def get_intrusion_alerts(self, limit: int = 50) -> List[Dict[str, Any]]:
        return list(
            self.db["intrusion_alerts"].find({}, {"_id": 0}).sort("timestamp", DESCENDING).limit(limit)
        )

    def add_traffic_log(self, log_doc: Dict[str, Any]) -> None:
        doc = dict(log_doc)
        doc.setdefault("timestamp", _utc_now())
        self.db["traffic_logs"].insert_one(doc)

    def get_traffic_logs(self, limit: int = 100) -> List[Dict[str, Any]]:
        return list(
            self.db["traffic_logs"].find({}, {"_id": 0}).sort("timestamp", DESCENDING).limit(limit)
        )

    def get_threat_breakdown(self) -> Dict[str, int]:
        pipeline = [
            {"$group": {"_id": "$threat_type", "count": {"$sum": 1}}},
        ]
        try:
            rows = list(self.db["traffic_logs"].aggregate(pipeline))
            return {r["_id"]: r["count"] for r in rows if r.get("_id")}
        except PyMongoError:
            return {}
