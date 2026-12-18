# -*- coding: utf-8 -*-
"""HeuristicEngine — bọc detector.analyze() hiện có, không sửa logic.

Giữ nguyên vai trò: cổng phân loại độc/lành nhanh (LIEF imports + entropy),
fallback khi GNN engine không khả dụng, và chế độ demo offline.
"""
from __future__ import annotations
from typing import Dict, Optional

from ..detector import analyze as _heuristic_analyze
from ..pe_features import PEFeatures


class HeuristicEngine:
    name = "heuristic"

    def analyze(self, feat: PEFeatures, file_path: Optional[str] = None) -> Dict:
        result = _heuristic_analyze(feat)
        result["engine"] = self.name
        return result
