# -*- coding: utf-8 -*-
"""OODScorer — điểm "lạ" (novelty/zero-day) bằng khoảng cách Mahalanobis trong không gian
component Z của LLMal.

Thay cho proxy `1 − max softmax` trước đây. Dựa trên artifact
`artifacts/ood_stats_bazaar.npz` (fit sẵn bằng `scripts/fit_ood_stats.py`):
mỗi họ đã biết là một cụm trong Z; mẫu lạ nằm xa mọi cụm → khoảng cách lớn.

Kiểm chứng khi fit (xem output script): leave-one-family-out AUROC ≈ 0.92,
bazaar-vs-drift (họ model chưa từng train, drift RE-ENCODE đúng aed_bazaar như production)
AUROC ≈ 0.93. (Đính chính 17/7 tối: số "1.00" trước đó là artifact — encoded/drift/*.pt
dùng aed_drift.pt, lệch encoder thổi phồng khoảng cách; xem scripts/probe_benign_ood.py
+ explore_openset_scores.py.)

⚠ Giới hạn đã đo (probe 17/7, scripts/probe_benign_ood.py): benign KHÔNG tách sạch trong Z
(model train malware-only) — benign-vs-bazaar AUROC ≈ 0.88, benign-vs-drift ≈ 0.70, benign
không cụm (AUROC cụm 0.21). Novelty score KHÔNG phân biệt được "lạ vì benign" với "lạ vì
họ mới"; verdict độc/lành vẫn phải do tầng khác quyết.

Calibrate d → novelty∈[0,1] bằng log-sigmoid neo ở đuôi trên của phân phối khoảng cách
họ đã biết (q99): mã độc họ quen đọc thấp (~0.1-0.5), biến thể lạ/drift đọc cao (~0.9+).
"""
from __future__ import annotations

import math
import os
import pathlib
import threading
from typing import Optional, Tuple

import numpy as np

_ARTIFACT = (pathlib.Path(__file__).resolve().parent / "artifacts" / "ood_stats_bazaar.npz")


class OODScorer:
    def __init__(self, artifact_path: Optional[str] = None):
        self._path = pathlib.Path(artifact_path or os.environ.get(
            "MALEVO_OOD_ARTIFACT", str(_ARTIFACT)))
        self._lock = threading.Lock()
        self._loaded = False
        self._means = self._cov_inv = None
        self._labels = []
        self._log_c = self._log_s = None
        self.available = self._path.is_file()

    def _ensure(self) -> None:
        if self._loaded:
            return
        with self._lock:
            if self._loaded:
                return
            data = np.load(self._path, allow_pickle=True)
            self._means = data["means"].astype(np.float64)       # (C,768)
            self._cov_inv = data["cov_inv"].astype(np.float64)   # (768,768)
            self._labels = [str(x) for x in data["labels"]]
            dist_pct = data["dist_pct"].astype(np.float64)       # (101,)
            # Neo calibrate ở q99 (mép "bình thường" của họ đã biết), scale theo q50..q99.
            q50 = max(dist_pct[50], 1e-6)
            q99 = max(dist_pct[99], q50 * 1.01)
            self._log_c = math.log(q99)
            self._log_s = max(math.log(q99) - math.log(q50), 0.5)
            self._loaded = True

    def score(self, z_flat: np.ndarray) -> Tuple[float, str, float]:
        """z_flat: (768,) vector Z đã flatten. → (novelty∈[0,1], họ gần nhất, khoảng cách thô)."""
        self._ensure()
        z = z_flat.astype(np.float64)
        best_d2, best_c = None, 0
        for c in range(self._means.shape[0]):
            diff = z - self._means[c]
            d2 = float(diff @ self._cov_inv @ diff)
            if best_d2 is None or d2 < best_d2:
                best_d2, best_c = d2, c
        dist = math.sqrt(max(best_d2, 0.0))
        # log-sigmoid: known malware → thấp, lạ/drift → ~1
        x = (math.log(max(dist, 1e-6)) - self._log_c) / self._log_s * 2.0
        novelty = 1.0 / (1.0 + math.exp(-x))
        return round(novelty, 3), self._labels[best_c], round(dist, 2)
