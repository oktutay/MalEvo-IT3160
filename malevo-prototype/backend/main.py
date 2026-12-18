# -*- coding: utf-8 -*-
"""MalEvo prototype — FastAPI backend.

Chạy:  uvicorn backend.main:app --reload --port 8000
Rồi mở http://localhost:8000
"""
from __future__ import annotations
import contextlib, os, tempfile, pathlib, threading

# Nạp .env (OPENAI_API_KEY, MALEVO_LLM_*) TRƯỚC khi import engine. File .env bị .gitignore
# chặn — không commit. Không lỗi nếu thiếu (seam LLM chỉ tắt, phần còn lại chạy bình thường).
try:
    from dotenv import load_dotenv
    load_dotenv(pathlib.Path(__file__).resolve().parent.parent / ".env")
except Exception:
    pass

from fastapi import FastAPI, UploadFile, File, Body
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import JSONResponse, FileResponse
from fastapi.staticfiles import StaticFiles

from .pe_features import extract, HAS_LIEF
from .demo_data import TIME_TRAVEL, EVOLUTION, DEMO_PROFILES, build_demo_features
from .engine import get_engine

ROOT = pathlib.Path(__file__).resolve().parent.parent
FRONTEND = ROOT / "frontend"

# Hardening input (sản phẩm nhận file mã độc = bề mặt tấn công #1)
MAX_UPLOAD_MB = int(os.environ.get("MALEVO_MAX_UPLOAD_MB", "30"))
_SAFE_SUFFIXES = {".exe", ".dll", ".bin", ".sys", ".scr"}


def _safe_suffix(filename: str | None) -> str:
    """Chỉ giữ suffix PE an toàn cho tên tạm; tránh path/nghĩa lạ từ tên upload."""
    ext = os.path.splitext(filename or "")[1].lower()
    return ext if ext in _SAFE_SUFFIXES else ""


@contextlib.asynccontextmanager
async def _lifespan(app: FastAPI):
    # Nạp trước GNN engine (JVM Ghidra + PalmTree + model, ~20-30s) ở luồng nền
    # để lượt phân tích đầu tiên không phải chờ; heuristic sẵn sàng ngay lập tức.
    eng = get_engine()
    if hasattr(eng, "warmup"):
        threading.Thread(target=eng.warmup, daemon=True).start()
    yield


app = FastAPI(title="MalEvo Prototype", version="0.2", lifespan=_lifespan)


@app.get("/api/health")
def health():
    eng = get_engine()
    return {
        "status": "ok",
        "lief": HAS_LIEF,
        "engine": eng.name,
        "gnn_ready": bool(getattr(eng, "_loaded", False)),
        "llm": bool(os.environ.get("OPENAI_API_KEY")),  # có thể sinh báo cáo AI on-demand?
        "attack": _attack_available(),                  # có capa cho MITRE ATT&CK?
    }


def _attack_available() -> bool:
    try:
        from .engine import attack
        return attack.available()
    except Exception:
        return False


@app.post("/api/analyze")
async def analyze_file(file: UploadFile = File(...)):
    data = await file.read()
    if len(data) > MAX_UPLOAD_MB * 1024 * 1024:
        return JSONResponse(
            {"error": f"File too large (limit {MAX_UPLOAD_MB} MB)"}, status_code=413)
    with tempfile.NamedTemporaryFile(delete=False, suffix=_safe_suffix(file.filename)) as tmp:
        tmp.write(data)
        tmp_path = tmp.name
    try:
        feat = extract(tmp_path, filename=file.filename)
        # Pipeline GNN (Ghidra + model) là blocking → chạy ở threadpool
        result = await run_in_threadpool(get_engine().analyze, feat, tmp_path)
        result["features"] = feat.to_dict()
        result["size_bytes"] = len(data)
        return JSONResponse(result)
    finally:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass


@app.post("/api/analyze-attack")
async def analyze_attack(file: UploadFile = File(...)):
    """MITRE ATT&CK qua capa (tĩnh, subprocess cô lập) — gọi THEO YÊU CẦU (nút bấm).
    Frontend gửi lại chính file đã upload. An toàn: capa disassemble tĩnh, không thực thi."""
    from .engine import attack as _attack
    data = await file.read()
    if len(data) > MAX_UPLOAD_MB * 1024 * 1024:
        return JSONResponse({"error": f"File too large (limit {MAX_UPLOAD_MB} MB)"}, status_code=413)
    with tempfile.NamedTemporaryFile(delete=False, suffix=_safe_suffix(file.filename)) as tmp:
        tmp.write(data)
        tmp_path = tmp.name
    try:
        out = await run_in_threadpool(_attack.run_capa, tmp_path)
        return JSONResponse(out, status_code=200 if not out.get("error") else 503)
    finally:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass


@app.post("/api/llm-report")
async def llm_report(payload: dict = Body(...)):
    """Sinh báo cáo LLM THEO YÊU CẦU (nút bấm) — chỉ diễn đạt lại bằng chứng đã có.
    Nhận JSON {verdict, family, confidence, novelty, packed, evidence_nodes, imported_apis}.
    An toàn: không đụng file, chỉ gọi OpenAI (key đọc từ .env). Thiếu key → trả {error}."""
    from .engine.explain_ig import generate_llm_report
    out = await run_in_threadpool(generate_llm_report, payload)
    status = 200 if not out.get("error") else 503
    return JSONResponse(out, status_code=status)


@app.get("/api/demo-profiles")
def demo_profiles():
    return [{"key": k, "title": v["title"]} for k, v in DEMO_PROFILES.items()]


@app.get("/api/analyze-demo/{profile_key}")
def analyze_demo(profile_key: str):
    if profile_key not in DEMO_PROFILES:
        return JSONResponse({"error": "Demo profile not found"}, status_code=404)
    feat = build_demo_features(profile_key)
    # Demo profile không có file thật → engine tự dùng đường heuristic
    result = get_engine().analyze(feat)
    result["features"] = feat.to_dict()
    result["size_bytes"] = 0
    result["demo"] = True
    return JSONResponse(result)


@app.get("/api/timetravel")
def timetravel():
    return TIME_TRAVEL


@app.get("/api/evolution")
def evolution():
    return EVOLUTION


# ----- Serve frontend -----
# no-cache cho index + /static: trình duyệt PHẢI hỏi lại server mỗi lần (vẫn được 304 nếu
# file không đổi). Không có dòng này, sửa app.js/styles.css xong tab đang mở vẫn chạy bản
# cũ trong cache → UI "nửa mới nửa cũ" (đã dính đúng lỗi này 24/7).
_NO_CACHE = {"Cache-Control": "no-cache, must-revalidate"}


@app.get("/")
def index():
    return FileResponse(str(FRONTEND / "index.html"), headers=_NO_CACHE)


class _NoCacheStatic(StaticFiles):
    def file_response(self, *args, **kwargs):
        resp = super().file_response(*args, **kwargs)
        resp.headers.update(_NO_CACHE)
        return resp


if FRONTEND.exists():
    app.mount("/static", _NoCacheStatic(directory=str(FRONTEND)), name="static")
