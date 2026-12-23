from typing import Dict, List, Tuple

import flwr as fl
import numpy as np

import config
from fl_engine.model import build_ids_model, evaluate_model, train_fedprox


class IoTFedProxClient(fl.client.NumPyClient):
    """Flower NumPyClient implementing FedProx local training on IoT traffic data."""

    def __init__(
        self,
        device_id: str,
        X_train: np.ndarray,
        y_train: np.ndarray,
        X_val: np.ndarray,
        y_val: np.ndarray,
        num_features: int,
        num_classes: int,
        mu: float = config.FEDPROX_MU,
    ):
        self.device_id = device_id
        self.X_train = X_train
        self.y_train = y_train
        self.X_val = X_val
        self.y_val = y_val
        self.mu = mu
        self.model = build_ids_model(num_features, num_classes)

    def get_parameters(self, config_dict: Dict) -> List[np.ndarray]:
        return self.model.get_weights()

    def fit(
        self, parameters: List[np.ndarray], config_dict: Dict
    ) -> Tuple[List[np.ndarray], int, Dict]:
        epochs = int(config_dict.get("local_epochs", config.LOCAL_EPOCHS))
        mu = float(config_dict.get("mu", self.mu))
        metrics = train_fedprox(
            self.model,
            global_weights=parameters,
            X_train=self.X_train,
            y_train=self.y_train,
            epochs=epochs,
            mu=mu,
        )
        metrics["device_id"] = self.device_id
        return self.model.get_weights(), len(self.X_train), metrics

    def evaluate(
        self, parameters: List[np.ndarray], config_dict: Dict
    ) -> Tuple[float, int, Dict]:
        self.model.set_weights(parameters)
        acc, f1 = evaluate_model(self.model, self.X_val, self.y_val)
        return float(1.0 - acc), len(self.X_val), {"accuracy": acc, "f1_score": f1}
