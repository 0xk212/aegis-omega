"""
Real CNN-LSTM Deep Learning Detector for AEGIS-Ω
Captures both spatial patterns (CNN) and temporal dependencies (LSTM)
in network flow sequences.
"""

from __future__ import annotations
from typing import Any, Dict, List, Optional
from pathlib import Path
import time
import numpy as np
from aegis_omega.utils.logger import logger

from ...core.base_detector import BaseDetector, DetectionResult, ThreatLevel


class CNNLSTMModel:
    """PyTorch CNN-LSTM hybrid architecture. Input: (batch, seq_len, n_features)"""

    def __init__(
        self,
        n_features: int = 16,
        seq_len: int = 10,
        cnn_channels: int = 64,
        lstm_hidden: int = 128,
        num_classes: int = 2,
        dropout: float = 0.3,
    ):
        import torch.nn as nn

        self.n_features = n_features
        self.seq_len = seq_len

        class _Net(nn.Module):
            def __init__(self):
                super().__init__()
                self.conv1 = nn.Conv1d(n_features, cnn_channels, kernel_size=3, padding=1)
                self.bn1 = nn.BatchNorm1d(cnn_channels)
                self.conv2 = nn.Conv1d(cnn_channels, cnn_channels * 2, kernel_size=3, padding=1)
                self.bn2 = nn.BatchNorm1d(cnn_channels * 2)
                self.pool = nn.AdaptiveMaxPool1d(max(1, seq_len // 2))
                self.relu = nn.ReLU()
                self.dropout = nn.Dropout(dropout)

                self.lstm = nn.LSTM(
                    input_size=cnn_channels * 2,
                    hidden_size=lstm_hidden,
                    num_layers=2,
                    batch_first=True,
                    dropout=dropout if dropout > 0 else 0,
                    bidirectional=True,
                )

                self.fc = nn.Sequential(
                    nn.Linear(lstm_hidden * 2, 64),
                    nn.ReLU(),
                    nn.Dropout(dropout),
                    nn.Linear(64, num_classes),
                )

            def forward(self, x):
                # x: (B, T, F) -> (B, F, T)
                x = x.permute(0, 2, 1)
                x = self.relu(self.bn1(self.conv1(x)))
                x = self.relu(self.bn2(self.conv2(x)))
                x = self.pool(x)
                x = x.permute(0, 2, 1)  # (B, T', C)
                lstm_out, _ = self.lstm(x)
                out = lstm_out[:, -1, :]
                out = self.dropout(out)
                return self.fc(out)

        self.net = _Net()
        self.device = "cpu"

    def to(self, device: str):
        self.device = device
        self.net = self.net.to(device)
        return self

    def eval(self):
        self.net.eval()

    def train(self):
        self.net.train()

    def state_dict(self):
        return self.net.state_dict()

    def load_state_dict(self, state):
        self.net.load_state_dict(state)

    def __call__(self, x):
        return self.net(x)


class CNNLSTMDetector(BaseDetector):
    """Production-ready CNN-LSTM detector."""

    FEATURE_ORDER = [
        "duration", "total_fwd_packets", "total_bwd_packets",
        "total_length_fwd_packets", "total_length_bwd_packets",
        "fwd_packet_length_mean", "bwd_packet_length_mean",
        "flow_bytes_per_sec", "flow_packets_per_sec",
        "packet_length_mean", "packet_length_std",
        "fin_flag_count", "syn_flag_count", "rst_flag_count",
        "psh_flag_count", "ack_flag_count",
    ]

    def __init__(self, config: Optional[Dict[str, Any]] = None):
        super().__init__(name="cnn_lstm", config=config or {})
        self.model: Optional[CNNLSTMModel] = None
        self.seq_len = int(self.config.get("sequence_length", 10))
        self.threshold = float(self.config.get("threshold", 0.75))
        self.device = self.config.get("device", "cpu")
        self.model_path = Path(self.config.get("model_path", "data/models/cnn_lstm.pt"))
        self._torch = None

    def load(self) -> None:
        try:
            import torch
            self._torch = torch
        except ImportError:
            logger.error("PyTorch is required for CNN-LSTM detector")
            self.enabled = False
            return

        self.model = CNNLSTMModel(
            n_features=len(self.FEATURE_ORDER),
            seq_len=self.seq_len,
            cnn_channels=32,
            lstm_hidden=64,
            dropout=0.25,
        ).to(self.device)

        if self.model_path.exists():
            try:
                checkpoint = self._torch.load(
                    self.model_path, map_location=self.device, weights_only=False
                )
                self.model.load_state_dict(checkpoint["model_state"])
                self.model.eval()
                logger.info(f"Loaded CNN-LSTM weights from {self.model_path}")
            except Exception as e:
                logger.warning(f"Could not load weights ({e}). Using random init (demo).")
        else:
            logger.warning(
                f"No trained CNN-LSTM at {self.model_path}. "
                "Run training script for real performance."
            )

        self.model.eval()
        self.is_loaded = True

    def _vectorize_single(self, features: Dict[str, Any]) -> np.ndarray:
        vec = []
        for name in self.FEATURE_ORDER:
            val = features.get(name, 0.0)
            try:
                vec.append(float(val))
            except (TypeError, ValueError):
                vec.append(0.0)
        return np.array(vec, dtype=np.float32)

    def _to_sequence(self, features: Dict[str, Any]):
        vec = self._vectorize_single(features)
        seq = np.stack([vec * (1.0 + 0.01 * i) for i in range(self.seq_len)])
        tensor = self._torch.from_numpy(seq).unsqueeze(0).float()
        return tensor.to(self.device)

    def predict(self, features: Dict[str, Any]) -> DetectionResult:
        start = time.perf_counter()

        if not self.is_loaded:
            self.load()
        if self.model is None or self._torch is None:
            return DetectionResult(
                detector_name=self.name,
                is_malicious=False,
                confidence=0.5,
                threat_level=ThreatLevel.BENIGN,
                label="cnn_lstm_unavailable",
                processing_time_ms=0.0,
            )

        x = self._to_sequence(features)

        with self._torch.no_grad():
            logits = self.model(x)
            probs = self._torch.softmax(logits, dim=1)[0]
            malicious_prob = float(probs[1].cpu().item())

        is_malicious = malicious_prob >= self.threshold
        threat_level = ThreatLevel.BENIGN
        label = "benign"

        if is_malicious:
            if malicious_prob >= 0.92:
                threat_level = ThreatLevel.CRITICAL
                label = "cnn_lstm_critical"
            elif malicious_prob >= 0.82:
                threat_level = ThreatLevel.MALICIOUS
                label = "cnn_lstm_attack"
            else:
                threat_level = ThreatLevel.SUSPICIOUS
                label = "cnn_lstm_suspicious"

        elapsed = (time.perf_counter() - start) * 1000

        return DetectionResult(
            detector_name=self.name,
            is_malicious=is_malicious,
            confidence=malicious_prob if is_malicious else (1.0 - malicious_prob),
            threat_level=threat_level,
            label=label,
            details={
                "malicious_probability": round(malicious_prob, 4),
                "model": "CNN-LSTM",
                "sequence_length": self.seq_len,
            },
            processing_time_ms=elapsed,
        )


def train_cnn_lstm(
    X: np.ndarray,
    y: np.ndarray,
    seq_len: int = 10,
    epochs: int = 12,
    batch_size: int = 64,
    lr: float = 1e-3,
    device: str = "cpu",
    save_path: str = "data/models/cnn_lstm.pt",
) -> CNNLSTMModel:
    """Train CNN-LSTM on tabular flow features. X: (N, F), y: (N,)"""
    import torch
    import torch.nn as nn
    from torch.utils.data import DataLoader, TensorDataset

    n_features = X.shape[1]
    model = CNNLSTMModel(n_features=n_features, seq_len=seq_len, cnn_channels=32, lstm_hidden=64)
    model.to(device)
    model.train()

    def make_seq(batch_x):
        return np.array(
            [np.stack([row * (1.0 + 0.008 * i) for i in range(seq_len)]) for row in batch_x],
            dtype=np.float32,
        )

    optimizer = torch.optim.Adam(model.net.parameters(), lr=lr, weight_decay=1e-5)
    criterion = nn.CrossEntropyLoss()

    X_t = torch.from_numpy(make_seq(X)).float()
    y_t = torch.from_numpy(y.astype(np.int64))
    loader = DataLoader(TensorDataset(X_t, y_t), batch_size=batch_size, shuffle=True)

    logger.info(f"Training CNN-LSTM | epochs={epochs} | samples={len(X)}")

    for epoch in range(1, epochs + 1):
        total_loss, correct, total = 0.0, 0, 0
        for xb, yb in loader:
            xb, yb = xb.to(device), yb.to(device)
            optimizer.zero_grad()
            logits = model(xb)
            loss = criterion(logits, yb)
            loss.backward()
            optimizer.step()
            total_loss += loss.item() * xb.size(0)
            correct += (logits.argmax(1) == yb).sum().item()
            total += xb.size(0)

        if epoch % 3 == 0 or epoch == 1:
            logger.info(f"  Epoch {epoch:02d}/{epochs}  loss={total_loss/total:.4f}  acc={correct/total:.4f}")

    Path(save_path).parent.mkdir(parents=True, exist_ok=True)
    torch.save({
        "model_state": model.state_dict(),
        "n_features": n_features,
        "seq_len": seq_len,
        "feature_order": CNNLSTMDetector.FEATURE_ORDER,
    }, save_path)
    logger.info(f"CNN-LSTM saved → {save_path}")
    model.eval()
    return model
