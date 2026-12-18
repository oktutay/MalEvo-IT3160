# -*- coding: utf-8 -*-
"""Interface chung cho các engine phân tích (theo SDLC plan §2.2).

Mọi engine trả về đúng schema JSON hiện có (xem malevo-prototype/backend/main.py):
verdict / label / confidence / family / family_ranking / zero_day / packed /
evidence / explanation — cộng thêm field mới (additive, không phá contract):

    engine: "gnn" | "heuristic" | "heuristic_fallback"
"""
from __future__ import annotations
from typing import Dict, Optional, Protocol

from ..pe_features import PEFeatures


class EngineError(RuntimeError):
    """Lỗi pipeline engine — caller sẽ fallback sang heuristic."""


class AnalysisEngine(Protocol):
    def analyze(self, feat: PEFeatures, file_path: Optional[str] = None) -> Dict:
        """Phân tích một PEFeatures (kèm đường dẫn file gốc nếu có) → dict kết quả."""
        ...
