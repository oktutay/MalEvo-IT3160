# -*- coding: utf-8 -*-
"""Chọn engine phân tích qua env MALEVO_ENGINE (SDLC plan §2.2).

    auto      (mặc định) — GNN nếu deps (torch/numpy/PyG) + gói LLMal khả dụng,
                           ngược lại tự lùi heuristic (KHÔNG làm sập server)
    gnn       — ưu tiên GNN; thiếu deps/gói vẫn lùi heuristic + cảnh báo stderr
    heuristic — chỉ bộ luật heuristic (demo offline, máy yếu, không cần torch/numpy)
"""
from __future__ import annotations

import os
import sys

from .base import AnalysisEngine, EngineError
from .heuristic import HeuristicEngine

_engine: AnalysisEngine | None = None


def get_engine() -> AnalysisEngine:
    global _engine
    if _engine is None:
        _engine = _make_engine(os.environ.get("MALEVO_ENGINE", "auto").lower())
    return _engine


def _make_engine(mode: str) -> AnalysisEngine:
    if mode == "heuristic":
        return HeuristicEngine()

    # Thử nạp đường GNN. Import .gnn kéo theo numpy (ood) + explain_ig, và probe torch —
    # BẤT KỲ lỗi nào (thiếu deps, gói LLMal vắng) → lùi heuristic, KHÔNG sập server.
    gnn_cls = None
    reason = ""
    try:
        from .gnn import GNNEngine, LLMAL_ROOT
        import torch  # noqa: F401 — probe dep nặng
        if LLMAL_ROOT.is_dir():
            gnn_cls = GNNEngine
        else:
            reason = f"không thấy gói LLMal tại {LLMAL_ROOT}"
    except Exception as e:  # ImportError (numpy/torch/PyG…) hoặc lỗi khác
        reason = f"thiếu phụ thuộc/không import được ({type(e).__name__}: {e})"

    if gnn_cls is not None:
        return gnn_cls()

    if mode == "gnn":
        print(f"[MalEvo] MALEVO_ENGINE=gnn nhưng {reason} → dùng heuristic. "
              f"Chạy `uv sync` trong malevo-prototype và dùng .venv để bật GNN.",
              file=sys.stderr)
    return HeuristicEngine()
