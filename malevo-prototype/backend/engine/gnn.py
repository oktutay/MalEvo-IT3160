# -*- coding: utf-8 -*-
"""GNNEngine — engine phân loại họ mã độc bằng model LLMal THẬT (checkpoint JE02).

Pipeline cho MỘT file PE (phân tích tĩnh 100%, không bao giờ thực thi file):

    PE ──auto_disasm (Ghidra headless / pyghidra)──▶ disasm JSON (GAGE format)
       ──build_ceg.ceg_from_disasm()──▶ CEG JSON
       ──encode_one() (PalmTree transformer.ep19 + AED aed_bazaar.pt)──▶ đồ thị PyG
       ──LLMalModel (GAT + layer fusion + K component heads)──▶ softmax 6 họ + Z
       ├─ OOD: Mahalanobis(Z) so với thống kê họ đã biết → novelty_score (ood.py)
       └─ IG: Integrated Gradients → khối lệnh ảnh hưởng nhất → giải thích (explain_ig.py)

Toàn bộ code pipeline (disasm/CEG/encode/model/IG) được import TRỰC TIẾP từ gói bàn giao
LLMal (mặc định: <repo>/LLMal/LLMal_package/LLMal, đổi qua env MALEVO_LLMAL_ROOT) —
không copy code, để bản của Bách là nguồn sự thật duy nhất.

GIỚI HẠN V1 (xem .claude/Docs/architecture.md):
- Model bazaar (JE02) là bộ phân loại 6 HỌ MÃ ĐỘC, KHÔNG có lớp "lành tính" → verdict
  độc/lành vẫn do heuristic quyết (kiến trúc 2 tầng); model gán họ + độ tin cậy.
  Field `verdict_basis` cho biết verdict do "model" hay "heuristic" quyết (minh bạch).
- Auto-detect lớp benign: nếu checkpoint (nhánh Detect, retrain có nhãn "benign") có lớp
  benign trong `labels` → `_has_benign_class=True` → model TỰ quyết độc/lành, bỏ cổng
  heuristic (verdict_basis="model", "real" hoàn toàn). Chỉ cần đổi MALEVO_GNN_CHECKPOINT,
  không phải sửa code. Xem "docs/handoff/Context - Bach retrain benign (Detect track) 18_7_2026.md".
- Cờ zero_day/`novelty_score` nay dùng **Mahalanobis trong không gian component Z** (bản
  thật, ood.py — LOFO AUROC≈0.92, bazaar-vs-drift ≈0.93 khi drift encode đúng aed_bazaar;
  số 1.0 cũ là artifact lệch encoder, xem docstring ood.py), không còn proxy softmax.
- Giải thích nay **bám bằng chứng IG** (explain_ig.py) đúng pipeline bài báo; bước frozen
  LLM viết văn bản để ở seam (mặc định template tiếng Việt, bật MALEVO_EXPLAIN_LLM=1).
- Chưa có timeout cứng cho bước Ghidra (hardening Sprint 4).

Env vars:
    MALEVO_LLMAL_ROOT          gốc repo LLMal trong gói bàn giao
    MALEVO_GNN_CHECKPOINT      file .pt (mặc định: JE02 bazaar best.pt)
    MALEVO_GNN_DEVICE          "cuda:0" / "cpu" (mặc định: tự phát hiện)
    MALEVO_ZERO_DAY_THRESHOLD  ngưỡng softmax phụ cho cờ zero-day (mặc định 0.55)
    MALEVO_NOVELTY_THRESHOLD   ngưỡng novelty (Mahalanobis) cho cờ zero-day (mặc định 0.6)
    MALEVO_IG_EXPLAIN=0        tắt giải thích IG (mặc định bật)
    MALEVO_IG_STEPS            số bước IG (mặc định 32; bài báo dùng 50)
    MALEVO_GNN_ALWAYS=1        chạy GNN cả khi heuristic kết luận lành (dev/benchmark)
    MALEVO_CLS_ONLY=1          demo phân loại/phát hiện mã độc: luôn chạy model, KHÔNG bao
                               giờ trả verdict benign (mọi file → family + % / zero-day)
"""
from __future__ import annotations

import contextlib
import importlib
import json
import os
import pathlib
import shutil
import sys
import tempfile
import threading
import time
from typing import Dict, List, Optional, Tuple

from ..pe_features import PEFeatures
from .base import EngineError
from .heuristic import HeuristicEngine
from .ood import OODScorer
from . import explain_ig

# ── Đường dẫn & cấu hình ────────────────────────────────────────────────────
_MALEVO_ROOT = pathlib.Path(__file__).resolve().parents[3]  # gốc repo MalEvo
_DEFAULT_LLMAL_ROOT = _MALEVO_ROOT / "LLMal" / "LLMal_package" / "LLMal"

# Kho weights trong repo (malevo-prototype/models/) — THẢ checkpoint vào đây là chạy được,
# không cần sửa env. File .pt bị .gitignore (nặng, dẫn xuất mã độc), nhưng cấu trúc + README
# giữ lại. Ưu tiên: env → models/ trong repo → checkpoint mặc định trong gói LLMal.
_MODELS_DIR = _MALEVO_ROOT / "malevo-prototype" / "models"


def _first_existing(*paths) -> Optional[pathlib.Path]:
    for p in paths:
        if p and pathlib.Path(p).is_file():
            return pathlib.Path(p)
    return None


LLMAL_ROOT = pathlib.Path(os.environ.get("MALEVO_LLMAL_ROOT", str(_DEFAULT_LLMAL_ROOT)))
_PKG_CKPT = (LLMAL_ROOT / "src" / "LLMal" / "Training" / "checkpoints"
             / "llmal" / "bazaar_20260512_152656" / "best.pt")
_DEFAULT_CKPT = _first_existing(_MODELS_DIR / "family" / "best.pt", _PKG_CKPT) or _PKG_CKPT
CHECKPOINT = pathlib.Path(os.environ.get("MALEVO_GNN_CHECKPOINT", str(_DEFAULT_CKPT)))
ZERO_DAY_THRESHOLD = float(os.environ.get("MALEVO_ZERO_DAY_THRESHOLD", "0.55"))
# Ngưỡng novelty (Mahalanobis) cho cờ zero-day — mã độc họ quen ~0.1-0.5, lạ/drift ~0.9+
NOVELTY_THRESHOLD = float(os.environ.get("MALEVO_NOVELTY_THRESHOLD", "0.6"))
GNN_ALWAYS = os.environ.get("MALEVO_GNN_ALWAYS", "") == "1"

# ── Chế độ CHỈ-PHÂN-LOẠI (track Cls — MẶC ĐỊNH BẬT từ 18/7) ─────────────────
# Sản phẩm hiện chỉ chuyên "phân loại + phát hiện mã độc": KHÔNG bao giờ kết luận "benign".
# → bỏ cổng heuristic, LUÔN chạy model (ngầm định always-run), verdict = họ mã độc + %
#   (hoặc zero-day khi novelty cao). Vẫn sinh báo cáo/giải thích/bằng chứng như thường.
# Lý do: model JE02 không có lớp benign nên mọi kết luận "lành" đều là heuristic đoán —
# vừa sai với malware đóng gói (false-negative), vừa sai với phần mềm lành đóng gói
# (false-positive kiểu LDPlayer). Việc phát hiện benign tách hẳn sang **track Detect**,
# thử nghiệm riêng sau (xem "docs/handoff/Context - Bach retrain benign (Detect track) 18_7_2026.md").
# Tắt bằng MALEVO_CLS_ONLY=0 (khôi phục kiến trúc 2 tầng có verdict benign).
CLS_ONLY = os.environ.get("MALEVO_CLS_ONLY", "1") == "1"

# Ngưỡng "đồ thị quá nhỏ" → phân loại kém tin cậy. Đo 18/7: đồ thị ~60-70 node làm logits
# cực đoan (spread ~139) → softmax bão hoà 100% (các lớp khác underflow về 0), trong khi
# đồ thị 2.5k-10k node cho phân bố lành mạnh (vd. 49/18/16/14%). Đồ thị bé thường là do
# file ĐÓNG GÓI: Ghidra chỉ disassemble được lớp vỏ giải nén, không thấy payload thật —
# cũng là lý do phân tích xong nhanh bất thường (~1-2s thay vì ~12s).
SMALL_GRAPH_NODES = int(os.environ.get("MALEVO_SMALL_GRAPH_NODES", "200"))

# Giải thích IG (bám bằng chứng). Mặc định bật; m=32 cho tương tác (bài báo dùng 50).
IG_EXPLAIN = os.environ.get("MALEVO_IG_EXPLAIN", "1") == "1"
IG_STEPS = int(os.environ.get("MALEVO_IG_STEPS", "32"))
IG_TOPK = int(os.environ.get("MALEVO_IG_TOPK", "6"))

# ── Tầng 1: cổng benign (track Detect — TÙY CHỌN, env-gated) ─────────────────
# Đặt MALEVO_DETECT_CHECKPOINT → bật kiến trúc 2 TẦNG: một model "detector" benign-vs-malware
# (train trên benign + drift + bazaar, encode bằng AED riêng — vd. aed_mixed.pt) chạy TRƯỚC làm
# cổng tầng 1. benign → trả luôn verdict "lành" thật (bỏ qua model họ). mã độc → chạy tiếp model
# họ tầng 2 (bazaar JE02 + OOD + IG như cũ). KHÔNG đặt env = giữ nguyên hành vi 1 tầng hiện tại
# (an toàn, không hồi quy demo). Cần cả AED của detector.
DETECT_CHECKPOINT = os.environ.get("MALEVO_DETECT_CHECKPOINT", "") or (
    str(_MODELS_DIR / "detector" / "best.pt")
    if (_MODELS_DIR / "detector" / "best.pt").is_file() else "")
DETECT_AED = os.environ.get("MALEVO_DETECT_AED", "") or (
    str(_MODELS_DIR / "detector" / "aed_mixed.pt")
    if (_MODELS_DIR / "detector" / "aed_mixed.pt").is_file() else "")

# Tham số disasm — PHẢI trùng với lúc tạo data train (scripts/LLMal/preprocess_bazaar.sh
# chạy auto_disasm.py với toàn bộ giá trị mặc định)
_DISASM_FILTER_LIBRARIES = False
_DISASM_MAX_INSNS = 512
# Hardening: cap số hàm để chặn đồ thị bệnh lý (file cực obfuscated). 0 = không giới hạn
# (giữ mặc định để KHÔNG lệch data train; đặt >0 chỉ khi cần chống DoS). Timeout wall-clock
# cứng cho JVM cần subprocess cô lập → Sprint 4.
MAX_FUNCS = int(os.environ.get("MALEVO_MAX_FUNCS", "0"))

# Tên hiển thị đẹp hơn cho một vài họ (giữ nguyên tên gốc của dataset ở model_info)
_FAMILY_DISPLAY = {"njrat": "njRAT", "Heodo": "Heodo (Emotet)"}


def _is_oom(e: BaseException) -> bool:
    """Nhận diện lỗi hết bộ nhớ GPU (torch.cuda.OutOfMemoryError hoặc RuntimeError chứa
    'out of memory') để retry với đồ thị nhỏ hơn thay vì lùi thẳng heuristic."""
    try:
        import torch
        if isinstance(e, getattr(torch.cuda, "OutOfMemoryError", ())):
            return True
    except Exception:
        pass
    return isinstance(e, RuntimeError) and "out of memory" in str(e).lower()


class GNNEngine:
    """Engine model thật; tự fallback sang heuristic khi pipeline lỗi."""

    name = "gnn"

    def __init__(self) -> None:
        self._heuristic = HeuristicEngine()
        self._load_lock = threading.Lock()
        self._run_lock = threading.Lock()   # serialize Ghidra + GPU: 1 file/lượt
        self._loaded = False
        self._load_error: Optional[str] = None
        # Các thành phần nạp lười (lần phân tích đầu hoặc warmup()):
        self._auto_disasm = None
        self._build_ceg = None
        self._encode_one = None
        self._palmtree = None
        self._aed_encoder = None
        self._model = None
        self._labels: List[str] = []
        self._has_benign_class = False   # True nếu checkpoint có nhãn "benign" (Detect-track)
        self._max_nodes: Optional[int] = None
        self._device = "cpu"
        self._llmal_src: Optional[str] = None
        self._ood = OODScorer()   # nhẹ; tự lazy-load artifact .npz khi score lần đầu
        # Tầng 1 detector (cổng benign) — chỉ nạp khi MALEVO_DETECT_CHECKPOINT được đặt
        self._detect_enabled = bool(DETECT_CHECKPOINT)
        self._detect_model = None
        self._detect_aed = None
        self._detect_labels: List[str] = []
        self._detect_benign_idx: Optional[int] = None
        self._detect_max_nodes: Optional[int] = None

    # ── Nạp toàn bộ stack (JVM + PalmTree + AED + model) ────────────────────
    def _ensure_loaded(self) -> None:
        if self._loaded:
            return
        with self._load_lock:
            if self._loaded:
                return
            if self._load_error:
                raise EngineError(self._load_error)
            try:
                self._do_load()
                self._loaded = True
            except Exception as e:  # ghi nhớ lỗi để không thử lại vô hạn
                self._load_error = f"Could not load GNN engine: {e}"
                raise EngineError(self._load_error) from e

    @staticmethod
    def _resolve_jdk() -> None:
        """Ghidra cần JDK ĐẦY ĐỦ (có javac) ≥21 — JRE không đủ.

        Thứ tự: MALEVO_JAVA_HOME → JAVA_HOME hiện có (nếu có javac) → JDK mới
        nhất trong ~/.jdks/ (cài user-space, không cần sudo). Tìm thấy thì set
        JAVA_HOME để LaunchSupport của Ghidra/pyghidra nhận đúng JDK.
        """
        def _is_jdk(p: pathlib.Path) -> bool:
            return (p / "bin" / "javac").is_file()

        forced = os.environ.get("MALEVO_JAVA_HOME")
        if forced:
            os.environ["JAVA_HOME"] = forced
            return
        cur = os.environ.get("JAVA_HOME")
        if cur and _is_jdk(pathlib.Path(cur)):
            return
        jdks = sorted(p for p in pathlib.Path.home().glob(".jdks/*") if _is_jdk(p))
        if jdks:
            os.environ["JAVA_HOME"] = str(jdks[-1])

    def _do_load(self) -> None:
        if not LLMAL_ROOT.is_dir():
            raise FileNotFoundError(f"LLMal package not found at {LLMAL_ROOT}")
        if not CHECKPOINT.is_file():
            raise FileNotFoundError(f"Checkpoint not found: {CHECKPOINT}")
        self._resolve_jdk()

        import torch  # deps nặng chỉ import khi thật sự dùng engine này

        src_llmal = LLMAL_ROOT / "src" / "LLMal"
        for p in (src_llmal / "Encoder", src_llmal / "Static_Analysis", src_llmal):
            sp = str(p)
            if sp not in sys.path:
                sys.path.insert(0, sp)

        # Module pipeline của gói LLMal (import theo convention sys.path của gói)
        self._auto_disasm = importlib.import_module("auto_disasm")
        self._build_ceg = importlib.import_module("build_ceg")
        self._encode_one = importlib.import_module("encode_graphs").encode_one

        self._device = os.environ.get("MALEVO_GNN_DEVICE") or (
            "cuda:0" if torch.cuda.is_available() else "cpu")

        # 1) JVM Ghidra (boot một lần cho cả tiến trình — ~15-25s)
        self._auto_disasm._init_worker(str(LLMAL_ROOT / "ghidra_12.0.4_PUBLIC"), "2G")

        # 2) PalmTree + AED (tham số khớp configs/LLMal/encode_bazaar.yaml)
        from palmtree_adapter import PalmTreeAdapter
        from aed import load_encoder
        palmtree_root = str(src_llmal / "Static_Analysis" / "PalmTree")
        self._palmtree = PalmTreeAdapter(
            palmtree_root=palmtree_root, device=self._device, batch_size=512)
        # PalmTree (eval_utils) bỏ qua tham số device: USE_CUDA đã được copy bằng
        # `from config import *` và torch.load không có map_location. Chạy CPU mà không ép ở
        # đây thì nó vẫn nạp lên GPU (GPU bận → "CUDA out of memory"; không GPU → lỗi).
        if not self._device.startswith("cuda"):
            from palmtree_adapter import _setup_palmtree_env
            _setup_palmtree_env(palmtree_root)
            importlib.import_module("eval_utils").USE_CUDA = False
            orig_load = torch.load
            torch.load = lambda *a, **kw: orig_load(*a, **{**kw, "map_location": "cpu"})
            try:
                self._palmtree._ensure_loaded()
            finally:
                torch.load = orig_load
        _aed_bazaar = _first_existing(
            _MODELS_DIR / "family" / "aed_bazaar.pt",
            src_llmal / "Encoder" / "checkpoints" / "aed_bazaar.pt",
        ) or (src_llmal / "Encoder" / "checkpoints" / "aed_bazaar.pt")
        self._aed_encoder = load_encoder(str(_aed_bazaar), embed_dim=64, device=self._device)

        # 3) Model LLMal từ checkpoint tự chứa (model_state + cfg + shapes)
        from Model.llmal import build_llmal_model
        ckpt = torch.load(str(CHECKPOINT), map_location=self._device, weights_only=False)
        cfg = ckpt["cfg"]
        model = build_llmal_model(cfg, n_classes=ckpt["n_classes"],
                                  in_channels=ckpt["in_channels"])
        model.load_state_dict(ckpt["model_state"])
        model.to(self._device).eval()
        # Đóng băng tham số: IG chỉ cần gradient theo INPUT x (grad vẫn chảy tới x qua các
        # param dù param không require_grad) → không tích lũy grad rác trên param mỗi lượt.
        for prm in model.parameters():
            prm.requires_grad_(False)
        self._model = model
        self._labels = list(cfg.get("labels", []))
        # Auto-detect: checkpoint nhánh Detect (retrain có lớp benign) → model tự quyết
        # độc/lành, KHÔNG cần cổng heuristic nữa. JE02 hiện tại không có nhãn này.
        self._has_benign_class = any(str(l).strip().lower() == "benign" for l in self._labels)
        self._max_nodes = cfg.get("gnn", {}).get("gat", {}).get("max_nodes")
        self._llmal_src = str(src_llmal)

        # Tầng 1 detector (cổng benign) — model + AED riêng, dùng chung CEG/PalmTree với tầng 2.
        # Chỉ bật khi có CẢ checkpoint detector VÀ AED của nó; thiếu AED → tắt (chạy 1 tầng).
        if self._detect_enabled:
            if not DETECT_AED or not pathlib.Path(DETECT_AED).is_file():
                self._detect_enabled = False
            else:
                self._detect_aed = load_encoder(DETECT_AED, embed_dim=64, device=self._device)
                dck = torch.load(str(DETECT_CHECKPOINT), map_location=self._device,
                                 weights_only=False)
                dmodel = build_llmal_model(dck["cfg"], n_classes=dck["n_classes"],
                                           in_channels=dck["in_channels"])
                dmodel.load_state_dict(dck["model_state"])
                dmodel.to(self._device).eval()
                for prm in dmodel.parameters():
                    prm.requires_grad_(False)
                self._detect_model = dmodel
                self._detect_labels = list(dck["cfg"].get("labels", []))
                self._detect_benign_idx = next(
                    (i for i, l in enumerate(self._detect_labels)
                     if str(l).strip().lower() == "benign"), None)
                self._detect_max_nodes = dck["cfg"].get("gnn", {}).get("gat", {}).get("max_nodes")

    def warmup(self) -> None:
        """Nạp trước JVM + models (gọi nền lúc server khởi động)."""
        try:
            self._ensure_loaded()
        except EngineError:
            pass  # lỗi đã lưu ở _load_error; lần analyze sau sẽ fallback heuristic

    # ── Pipeline model cho 1 file ───────────────────────────────────────────
    def _classify(self, file_path: str, feat: PEFeatures) -> Dict:
        import torch

        timings: Dict[str, float] = {}

        # Stage 1 — Ghidra disasm (một lần; ~vài giây, không đụng GPU)
        t0 = time.perf_counter()
        proj_dir = tempfile.mkdtemp(prefix="malevo_ghidra_")
        try:
            disasm = self._auto_disasm._extract_disasm(
                file_path, proj_dir,
                filter_libraries=_DISASM_FILTER_LIBRARIES,
                max_insns_per_block=_DISASM_MAX_INSNS,
                max_functions=MAX_FUNCS)
        finally:
            shutil.rmtree(proj_dir, ignore_errors=True)
        if not disasm.get("functions"):
            raise EngineError("Ghidra extracted no functions from the file")
        timings["disasm"] = time.perf_counter() - t0

        # Stage 2 — dựng CEG (một lần)
        t0 = time.perf_counter()
        ceg = self._build_ceg.ceg_from_disasm(disasm)
        timings["ceg"] = time.perf_counter() - t0

        # Tầng 1 — cổng benign (nếu bật). benign → trả luôn, KHÔNG chạy model họ (tầng 2).
        if self._detect_enabled and self._detect_model is not None:
            t_d = time.perf_counter()
            is_benign, benign_p = self._detect_gate(ceg)
            dt_detect = round(time.perf_counter() - t_d, 2)
            if is_benign:
                return {"gate_benign": True, "gate_benign_prob": benign_p,
                        "n_nodes": len(ceg.get("Nodes", [])),
                        "n_edges": len(ceg.get("Edges", [])),
                        "timings": {**timings, "detect": dt_detect}}
            timings["detect"] = dt_detect

        # Stage 3-6 — encode + model + OOD + IG trên GPU, CÓ RETRY chống CUDA OOM.
        # File lớn (đồ thị chục nghìn node) từng làm tràn VRAM → lùi heuristic ra verdict
        # sai. Nay: cắt node giảm dần (+ tắt IG) rồi mới chịu thua. Cắt node TRƯỚC encode là
        # faithful — đặc trưng mỗi node độc lập, kết quả cho các node giữ lại y hệt cách
        # Training/dataset.py cắt max_nodes — nhưng chặn bộ nhớ theo số node.
        base_cap = self._max_nodes or 5000
        attempts = [(base_cap, IG_EXPLAIN), (min(base_cap, 2000), False), (800, False)]
        last_oom = None
        for cap, do_ig in attempts:
            try:
                out = self._run_model(ceg, feat, node_cap=cap, do_ig=do_ig)
                out["timings"] = {**timings, **out["timings"]}
                total_nodes = len(ceg.get("Nodes", []))
                if total_nodes > cap:
                    out["capped_nodes"] = cap  # đã cắt bớt vì đồ thị lớn
                return out
            except Exception as e:
                if not _is_oom(e):
                    raise
                last_oom = e
                if self._device.startswith("cuda"):
                    torch.cuda.empty_cache()
        raise EngineError(f"CUDA out of memory even at reduced graph size: {last_oom}")

    def _run_model(self, ceg: Dict, feat: PEFeatures, node_cap: int, do_ig: bool) -> Dict:
        """Encode + forward + OOD + (tùy chọn) IG. Cắt CEG về node_cap TRƯỚC encode để chặn
        VRAM; luôn empty_cache khi xong (kể cả lỗi) để không tích lũy phân mảnh qua các lần."""
        import numpy as np
        import torch
        import torch.nn.functional as F
        from torch_geometric.data import Batch, Data

        timings: Dict[str, float] = {}
        nodes = ceg.get("Nodes", [])
        if node_cap is not None and len(nodes) > node_cap:
            ceg = {"Nodes": nodes[:node_cap], "Edges": ceg.get("Edges", [])}

        try:
            # Stage 3 — encode PalmTree + AED (encode_one đọc CEG từ file JSON)
            t0 = time.perf_counter()
            with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as tmp:
                json.dump(ceg, tmp, separators=(",", ":"))
                ceg_path = tmp.name
            try:
                amp_ctx = ((lambda: torch.autocast(device_type="cuda"))
                           if self._device.startswith("cuda") else contextlib.nullcontext)
                enc = self._encode_one(ceg_path, self._aed_encoder, self._palmtree,
                                       max_insns=128, device=self._device, amp_ctx=amp_ctx)
            finally:
                os.unlink(ceg_path)
            if enc is None:
                raise EngineError("Empty CEG — could not encode the graph")
            timings["encode"] = time.perf_counter() - t0

            # Stage 4 — forward LLMal (node đã cắt từ trước; ceg_nodes ↔ hàng node_features)
            t0 = time.perf_counter()
            x, ei, ea = enc["node_features"], enc["edge_index"], enc["edge_attr"]
            ceg_nodes = ceg.get("Nodes", [])[:int(x.shape[0])]
            single = Data(x=x, edge_index=ei, edge_attr=ea)
            batch = Batch.from_data_list([single]).to(self._device)
            with torch.no_grad():
                model_out = self._model(batch)
                probs = F.softmax(model_out["logits"], dim=1)[0].cpu().numpy()
                z_flat = model_out["Z"].flatten(1)[0].cpu().numpy()
            timings["infer"] = time.perf_counter() - t0

            order = np.argsort(-probs)
            pred_class = int(order[0])
            ranking: List[Tuple[str, float]] = [
                (self._labels[i], float(probs[i])) for i in order]

            # Stage 5 — điểm "lạ" (OOD) bằng Mahalanobis trong không gian Z
            if self._ood.available:
                novelty, ood_nearest, ood_dist = self._ood.score(z_flat)
            else:  # thiếu artifact → lùi proxy softmax cũ
                novelty, ood_nearest, ood_dist = round(1.0 - float(probs.max()), 3), \
                    self._labels[pred_class], None

            # Stage 6 — bằng chứng IG (grad-enabled). OOM ở đây → ném lại để retry tắt IG;
            # lỗi IG khác → không chặn verdict.
            evidence = None
            if do_ig and ceg_nodes:
                t0 = time.perf_counter()
                try:
                    evidence = explain_ig.compute_evidence(
                        self._model, single.to(self._device), ceg_nodes, pred_class,
                        self._llmal_src, feat, m=IG_STEPS, top_k=IG_TOPK)
                except Exception as e:
                    if _is_oom(e):
                        raise
                    evidence = {"error": str(e)}
                finally:
                    self._model.zero_grad(set_to_none=True)
                timings["ig"] = time.perf_counter() - t0

            return {
                "ranking": ranking,           # [(họ, xác suất)] giảm dần, đủ 6 họ
                "n_nodes": int(x.shape[0]),
                "n_edges": int(ei.shape[1]),
                "novelty": novelty,
                "ood_nearest": ood_nearest,
                "ood_distance": ood_dist,
                "evidence": evidence,
                "timings": {k: round(v, 2) for k, v in timings.items()},
            }
        finally:
            if self._device.startswith("cuda"):
                torch.cuda.empty_cache()

    def _detect_gate(self, ceg: Dict) -> Tuple[bool, float]:
        """Tầng 1: encode CEG bằng AED của detector → benign vs malware.
        Trả (is_benign, benign_prob). Dùng chung CEG/PalmTree với tầng 2, chỉ khác AED + model."""
        import torch
        import torch.nn.functional as F
        from torch_geometric.data import Batch, Data
        nodes = ceg.get("Nodes", [])
        cap = self._detect_max_nodes or 5000
        if len(nodes) > cap:
            ceg = {"Nodes": nodes[:cap], "Edges": ceg.get("Edges", [])}
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as tmp:
            json.dump(ceg, tmp, separators=(",", ":"))
            ceg_path = tmp.name
        try:
            amp_ctx = ((lambda: torch.autocast(device_type="cuda"))
                       if self._device.startswith("cuda") else contextlib.nullcontext)
            enc = self._encode_one(ceg_path, self._detect_aed, self._palmtree,
                                   max_insns=128, device=self._device, amp_ctx=amp_ctx)
        finally:
            os.unlink(ceg_path)
        if enc is None:
            return False, 0.0   # không encode được → để tầng 2 xử lý
        single = Data(x=enc["node_features"], edge_index=enc["edge_index"],
                      edge_attr=enc["edge_attr"])
        batch = Batch.from_data_list([single]).to(self._device)
        try:
            with torch.no_grad():
                probs = F.softmax(self._detect_model(batch)["logits"], dim=1)[0].cpu().numpy()
        finally:
            if self._device.startswith("cuda"):
                torch.cuda.empty_cache()
        pred = int(probs.argmax())
        benign_p = (float(probs[self._detect_benign_idx])
                    if self._detect_benign_idx is not None else 0.0)
        return (pred == self._detect_benign_idx), benign_p

    def _merge_gate_benign(self, heur: Dict, out: Dict) -> Dict:
        """Verdict BENIGN từ cổng tầng 1 (detector) — không có họ/OOD/IG."""
        p = out.get("gate_benign_prob", 0.0)
        return {
            "verdict": "benign",
            "label": "BENIGN — screened clean by the detection gate",
            "confidence": round(p, 2),
            "verdict_basis": "model",
            "family": None,
            "family_ranking": [],
            "zero_day": False,
            "warnings": [],
            "variant_score": 0.0,
            "variant_of": None,
            "novelty_score": 0.0,
            "packed": heur.get("packed", False),
            "evidence": heur.get("evidence", []),
            "evidence_nodes": [],
            "explanation": ("The tier-1 detection gate (a benign-vs-malware model trained on "
                            "benign plus malware from multiple families) classified this file as "
                            "benign, so no malware-family analysis was run. If the source is "
                            "untrusted, scan it further before trusting it."),
            "engine": self.name,
            "model_info": {
                "model": "LLMal tiered — tier-1 benign gate (detector) + tier-2 family (JE02)",
                "checkpoint": pathlib.Path(DETECT_CHECKPOINT).parent.name + "/"
                              + pathlib.Path(DETECT_CHECKPOINT).name,
                "device": self._device,
                "tier": 1,
                "detect_labels": self._detect_labels,
                "graph": {"n_nodes": out.get("n_nodes", 0), "n_edges": out.get("n_edges", 0)},
                "timings_s": out.get("timings", {}),
            },
        }

    # ── API engine ──────────────────────────────────────────────────────────
    def analyze(self, feat: PEFeatures, file_path: Optional[str] = None) -> Dict:
        heur = self._heuristic.analyze(feat, file_path)

        # Không có file thật (demo profile) / không phải PE → dùng heuristic
        # (demo profile là dữ liệu hardcoded, KHÔNG phải suy luận model — xem
        # frontend/README "demo vs real").
        if file_path is None or not feat.is_pe:
            heur.setdefault("verdict_basis", "heuristic")
            return heur

        # Cần model nạp xong để biết checkpoint có lớp benign hay không (quyết định có
        # dùng cổng heuristic hay không). Lỗi nạp → fallback heuristic.
        try:
            self._ensure_loaded()
        except Exception as e:
            heur["engine"] = "heuristic_fallback"
            heur["engine_error"] = str(e)
            heur["verdict_basis"] = "heuristic"
            return heur

        # cls-only chỉ áp dụng khi model CHƯA có lớp benign; khi cắm checkpoint track
        # Detect (có nhãn benign) thì tự tắt để model tự quyết độc/lành hợp lệ.
        cls_only = self._cls_only()

        # Cổng 2 tầng CHỈ khi model KHÔNG có lớp benign (JE02) và KHÔNG ở chế độ cls-only:
        # heuristic kết luận lành → không chạy model họ mã độc (model sẽ ép gán 1 họ →
        # false-positive kiểu LDPlayer). Nếu checkpoint có lớp benign (track Detect) →
        # LUÔN chạy model, model tự quyết. MALEVO_GNN_ALWAYS=1 ép chạy để dev/benchmark.
        if (heur["verdict"] == "benign" and not self._has_benign_class
                and not GNN_ALWAYS and not cls_only):
            heur["verdict_basis"] = "heuristic"
            return heur

        try:
            with self._run_lock:
                out = self._classify(file_path, feat)
        except Exception as e:
            if cls_only:
                # Track Cls: KHÔNG lùi về heuristic (nó có thể phán "benign" sai cho mã
                # độc đóng gói) — báo lỗi thẳng để biết pipeline hỏng.
                return {
                    "verdict": "unknown",
                    "label": "Could not analyze — model pipeline failed",
                    "confidence": 0.0, "verdict_basis": "model", "family": None,
                    "zero_day": False, "packed": heur.get("packed", False),
                    "evidence": heur.get("evidence", []),
                    "explanation": f"The analysis pipeline failed: {e}",
                    "engine": "gnn", "engine_error": str(e),
                }
            heur["engine"] = "heuristic_fallback"
            heur["engine_error"] = str(e)
            heur["verdict_basis"] = "heuristic"
            return heur

        return self._merge(heur, out, feat)

    def _cls_only(self) -> bool:
        """Chế độ chỉ-phân-loại có hiệu lực? (tắt khi model đã có lớp benign)."""
        return CLS_ONLY and not self._has_benign_class

    # ── Ghép kết quả model vào contract JSON hiện có ────────────────────────
    def _merge(self, heur: Dict, out: Dict, feat: PEFeatures) -> Dict:
        # Tầng 1 kết luận benign → verdict "lành" thật từ detector (bỏ qua model họ + OOD/IG).
        if out.get("gate_benign"):
            return self._merge_gate_benign(heur, out)
        top_family_raw, top_p = out["ranking"][0]
        top_family = _FAMILY_DISPLAY.get(top_family_raw, top_family_raw)
        novelty = out["novelty"]

        # model_benign: checkpoint Detect-track dự đoán chính lớp "benign" → verdict THẬT
        # từ model (không heuristic). heuristic_benign: JE02 không có lớp benign → cổng
        # độc/lành vẫn do heuristic (chỉ tới đây khi heuristic nói benign + GNN_ALWAYS=1).
        model_benign = self._has_benign_class and top_family_raw.strip().lower() == "benign"
        heuristic_benign = (not self._has_benign_class) and heur["verdict"] == "benign"

        # Cờ zero-day: novelty (Mahalanobis, tín hiệu chính) HOẶC softmax quá thấp.
        # Giữ riêng hai nguyên nhân — ý nghĩa khác nhau, phần giải thích diễn đạt khác nhau.
        novelty_high = novelty >= NOVELTY_THRESHOLD
        softmax_low = top_p < ZERO_DAY_THRESHOLD
        zero_day = novelty_high or softmax_low

        # Track Cls (cls-only): bỏ mọi nhánh benign → luôn ra family + % / zero-day.
        # (model_benign chỉ xảy ra khi checkpoint có lớp benign, lúc đó cls_only đã tự tắt)
        cls_only = self._cls_only()
        if model_benign and not cls_only:
            verdict, label, family = "benign", "BENIGN — no malware family matched", None
            confidence = round(top_p, 2)
            verdict_basis = "model"
        elif heuristic_benign and not cls_only:
            verdict, label, family = "benign", heur["label"], None
            confidence = heur["confidence"]
            verdict_basis = "heuristic"
        elif zero_day:
            verdict = "zero_day"
            label = "MALWARE — suspected NEW variant (zero-day)"
            family = f"{top_family} (near match)"
            confidence = round(top_p, 2)
            verdict_basis = "model"
        else:
            verdict = "malware"
            label = f"MALWARE — {top_family} family"
            family = top_family
            confidence = round(top_p, 2)
            verdict_basis = "model"

        evidence = out.get("evidence") or {}
        explanation = explain_ig.to_report(
            verdict, family, top_p, novelty, evidence, feat, heur["packed"],
            novelty_high=novelty_high, softmax_low=softmax_low)

        # Cảnh báo độ tin cậy: đồ thị quá nhỏ ⇒ softmax bão hoà (xem SMALL_GRAPH_NODES).
        warnings: List[str] = []
        if out["n_nodes"] < SMALL_GRAPH_NODES:
            warnings.append(
                f"Very small code graph ({out['n_nodes']} blocks) — Ghidra could only "
                f"disassemble a small stub. The file is likely PACKED, so the family "
                f"prediction is unreliable and the percentages are saturated "
                f"(a near-100% here does not mean high confidence).")
        elif heur["packed"]:
            warnings.append(
                "The file looks packed/encrypted — static analysis may only see the "
                "unpacking stub, which lowers the reliability of the family prediction.")

        result = {
            "verdict": verdict,
            "label": label,
            "confidence": confidence,
            # Cơ sở của verdict độc/lành: "model" = model thật quyết (real hoàn toàn);
            # "heuristic" = cổng heuristic quyết (JE02 không có lớp benign — xem docstring).
            "verdict_basis": verdict_basis,
            "family": family,
            "family_ranking": [
                {"family": _FAMILY_DISPLAY.get(f, f), "score": round(p, 3),
                 "matched_apis": []}
                for f, p in out["ranking"][:4]
            ],
            "zero_day": (verdict == "zero_day"),
            # Cảnh báo độ tin cậy hiển thị cho người dùng (đồ thị nhỏ / packed)
            "warnings": warnings,
            # Chỉ số SUY DIỄN (không phải xác suất đã hiệu chuẩn): khả năng mẫu này là
            # BIẾN THỂ của họ gần nhất = (mức giống họ đó) × (mức lệch khỏi cụm đã học).
            # Cao khi vừa giống họ X nhất VỪA nằm xa cụm X → "biến thể mới của X".
            # Thấp khi novelty thấp (mẫu X thường) hoặc khi không họ nào trội (không rõ của ai).
            "variant_score": round(top_p * novelty, 3),
            "variant_of": top_family,
            # Điểm "lạ" liên tục cho gauge UI — Mahalanobis trong không gian component Z
            # (bản thật; LOFO AUROC≈0.92, bazaar-vs-drift ≈0.93). Proxy softmax nếu
            # thiếu artifact ood_stats.
            "novelty_score": novelty,
            "packed": heur["packed"],
            "evidence": heur["evidence"],           # API nhạy cảm từ bảng import (LIEF)
            "evidence_nodes": evidence.get("top_nodes", []),  # khối lệnh IG-ảnh-hưởng-nhất
            "explanation": explanation,
            "engine": self.name,
            "model_info": {
                "model": "LLMal JE02 — GAT + HSIC (MalwareBazaar, 6 families)",
                "checkpoint": CHECKPOINT.parent.name + "/" + CHECKPOINT.name,
                "device": self._device,
                "labels": self._labels,
                "has_benign_class": self._has_benign_class,
                # cls_only=True: chế độ chỉ-phân-loại (không kết luận benign) — track Cls
                "cls_only": cls_only,
                "graph": {"n_nodes": out["n_nodes"], "n_edges": out["n_edges"],
                          **({"capped_to": out["capped_nodes"]} if out.get("capped_nodes") else {})},
                "timings_s": out["timings"],
                "zero_day_threshold": ZERO_DAY_THRESHOLD,
                "novelty_threshold": NOVELTY_THRESHOLD,
                "ood": {
                    "method": "mahalanobis-Z" if self._ood.available else "softmax-proxy",
                    "distance": out.get("ood_distance"),
                    "nearest_family": _FAMILY_DISPLAY.get(
                        out.get("ood_nearest"), out.get("ood_nearest")),
                },
                "ig": {
                    "steps": IG_STEPS,
                    "top_k": IG_TOPK,
                    "n_evidence_nodes": evidence.get("n_evidence_nodes", 0),
                    "faithfulness": "Paper's IG deletion sweep confirms these blocks drive the prediction",
                } if evidence.get("top_nodes") else None,
            },
        }
        return result
