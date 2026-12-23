import io
from typing import Dict, List, Tuple

import numpy as np
import tensorflow as tf
from sklearn.metrics import accuracy_score, f1_score

import config


def build_ids_model(num_features: int, num_classes: int) -> tf.keras.Model:
    """Build a compact MLP intrusion detection classifier for IoT flow telemetry."""
    model = tf.keras.Sequential(
        [
            tf.keras.layers.Input(shape=(num_features,)),
            tf.keras.layers.Dense(128, activation="relu"),
            tf.keras.layers.Dropout(0.2),
            tf.keras.layers.Dense(64, activation="relu"),
            tf.keras.layers.Dropout(0.2),
            tf.keras.layers.Dense(32, activation="relu"),
            tf.keras.layers.Dense(num_classes, activation="softmax"),
        ]
    )
    return model


def train_fedprox(
    model: tf.keras.Model,
    global_weights: List[np.ndarray],
    X_train: np.ndarray,
    y_train: np.ndarray,
    epochs: int = config.LOCAL_EPOCHS,
    batch_size: int = config.BATCH_SIZE,
    learning_rate: float = config.LEARNING_RATE,
    mu: float = config.FEDPROX_MU,
) -> Dict[str, float]:
    """
    Train local IDS model using the FedProx objective:
        L_fedprox(w) = CrossEntropy(w) + (mu / 2) * ||w - w_global||^2
    """
    model.set_weights(global_weights)
    global_tensors = [tf.constant(w, dtype=tf.float32) for w in global_weights]

    optimizer = tf.keras.optimizers.Adam(learning_rate=learning_rate)
    loss_fn = tf.keras.losses.SparseCategoricalCrossentropy()

    dataset = (
        tf.data.Dataset.from_tensor_slices((X_train, y_train))
        .shuffle(buffer_size=max(len(X_train), 1))
        .batch(batch_size)
    )

    last_loss = 0.0
    for _ in range(epochs):
        epoch_losses = []
        for x_batch, y_batch in dataset:
            with tf.GradientTape() as tape:
                preds = model(x_batch, training=True)
                ce_loss = loss_fn(y_batch, preds)
                prox_term = tf.add_n(
                    [
                        tf.reduce_sum(tf.square(w - w_g))
                        for w, w_g in zip(model.trainable_weights, global_tensors)
                    ]
                )
                total_loss = ce_loss + 0.5 * mu * prox_term

            grads = tape.gradient(total_loss, model.trainable_weights)
            optimizer.apply_gradients(zip(grads, model.trainable_weights))
            epoch_losses.append(float(total_loss.numpy()))
        last_loss = float(np.mean(epoch_losses)) if epoch_losses else 0.0

    acc, f1 = evaluate_model(model, X_train, y_train)
    return {"loss": last_loss, "accuracy": acc, "f1_score": f1}


def evaluate_model(
    model: tf.keras.Model, X: np.ndarray, y: np.ndarray
) -> Tuple[float, float]:
    """Evaluate accuracy and macro F1-score (in [0, 1])."""
    probs = model(X, training=False).numpy()
    preds = np.argmax(probs, axis=1)
    acc = float(accuracy_score(y, preds))
    f1 = float(f1_score(y, preds, average="macro", zero_division=0))
    return acc, f1


def serialize_weights(weights: List[np.ndarray]) -> bytes:
    """Serialize list of NumPy weight arrays into deterministic compressed bytes."""
    buf = io.BytesIO()
    np.savez_compressed(buf, **{f"arr_{i}": w for i, w in enumerate(weights)})
    return buf.getvalue()


def deserialize_weights(data: bytes) -> List[np.ndarray]:
    """Deserialize compressed bytes back into list of NumPy weight arrays."""
    buf = io.BytesIO(data)
    with np.load(buf) as npz:
        keys = sorted(npz.files, key=lambda k: int(k.split("_")[1]))
        return [npz[k] for k in keys]
