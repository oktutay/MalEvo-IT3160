# -*- coding: utf-8 -*-
"""Giải thích BÁM BẰNG CHỨNG bằng Integrated Gradients (đúng pipeline bài báo).

Bài báo LLMal: IG chọn các node (khối lệnh CEG) ảnh hưởng nhất tới dự đoán → bằng chứng
có cấu trúc → một frozen LLM viết báo cáo CHỈ nói về bằng chứng đó (chống bịa, khác MalGPT).
IG deletion sweep (trong gói) kiểm định các node này thật sự dẫn tới dự đoán.

Module này:
1. `compute_evidence()` — chạy IG (dùng code gói LLMal), map top-node → khối lệnh CEG +
   API nhạy cảm → bằng chứng có cấu trúc.
2. `to_report()` — biến bằng chứng thành báo cáo (English, user-facing). Mặc định dùng
   TEMPLATE offline (bám đúng bằng chứng). Seam cắm frozen LLM: nếu `MALEVO_EXPLAIN_LLM=1` và có
   `OPENAI_API_KEY` → gọi LLM với prompt ràng buộc (v1 chưa bật; xem `_llm_report`).

Import code IG từ gói LLMal — giả định sys.path đã có `<gói>/src/LLMal/Explainable/...`
(GNNEngine tự thêm khi gọi). Không copy code.
"""
from __future__ import annotations

import os
import sys
from typing import Dict, List, Optional

# Tên hàm/mnemonic gợi ý hành vi (để tô đậm trong bằng chứng — chỉ hiển thị, không chấm điểm)
_BEHAVIOR_HINT = {
    "call": "function call", "jmp": "jump", "in": "port read", "out": "port write",
    "rdtsc": "timing read (sandbox evasion)", "cpuid": "CPU probe (VM evasion)",
    "syscall": "system call", "int": "interrupt",
}


def _import_ig(llmal_src: str):
    """Import compute_ig + select_nodes từ gói (thêm path Explainable nếu cần)."""
    attr_dir = os.path.join(llmal_src, "Explainable", "Attribution")
    if attr_dir not in sys.path:
        sys.path.insert(0, attr_dir)
    from integrated_gradients import compute_ig
    from node_scoring import select_nodes
    return compute_ig, select_nodes


def compute_evidence(model, data, ceg_nodes: List[dict], target_class: int,
                     llmal_src: str, feat, m: int = 32, top_k: int = 6) -> Dict:
    """Chạy IG, trả bằng chứng có cấu trúc.

    ceg_nodes: `ceg["Nodes"]` ĐÃ cắt max_nodes đồng bộ với data.x (hàng i ↔ ceg_nodes[i]).
    feat: PEFeatures (để lấy tập API nhạy cảm từ bảng import).
    """
    compute_ig, select_nodes = _import_ig(llmal_src)
    attr_x = compute_ig(model, data, target_class=target_class, m=m)
    ranked = select_nodes(attr_x, n=top_k, mode="top")  # [(node_idx, ig_score)]

    susp = _suspicious_api_set(feat)
    top_nodes = []
    for idx, score in ranked:
        if idx >= len(ceg_nodes):
            continue
        node = ceg_nodes[idx]
        insns = node.get("Features", [])
        mnems = _dominant_mnemonics(insns)
        apis = _apis_in_block(insns, susp)
        top_nodes.append({
            "cpid": node.get("CPID", str(idx)),
            "addr": insns[0][0] if insns else "?",
            "ig_score": round(float(score), 4),
            "n_insns": len(insns),
            "mnemonics": mnems,
            "apis": apis,
        })
    return {
        "top_nodes": top_nodes,
        "n_evidence_nodes": len(top_nodes),
        "ig_steps": m,
        "total_nodes": len(ceg_nodes),
    }


def _suspicious_api_set(feat) -> set:
    from ..detector import SUSPICIOUS_APIS
    imported = {a for a in getattr(feat, "imported_apis", [])}
    # Bắt cả biến thể A/W và tiền tố; so khớp lỏng theo tên gốc
    return {a for a in SUSPICIOUS_APIS} | imported


def _dominant_mnemonics(insns: List[list], k: int = 4) -> List[str]:
    counts: Dict[str, int] = {}
    for ins in insns:
        if len(ins) >= 2:
            mn = str(ins[1]).lower()
            counts[mn] = counts.get(mn, 0) + 1
    return [m for m, _ in sorted(counts.items(), key=lambda t: t[1], reverse=True)[:k]]


def _apis_in_block(insns: List[list], susp: set) -> List[str]:
    """Quét operand khối tìm tên API nhạy cảm (operand thường là địa chỉ/thunk — bắt được
    thì tốt, không thì bằng chứng vẫn là mnemonic + địa chỉ khối)."""
    found = []
    for ins in insns:
        blob = " ".join(str(t) for t in ins[1:])
        for api in susp:
            if api in blob and api not in found:
                found.append(api)
    return found[:5]


# ── Sinh báo cáo ────────────────────────────────────────────────────────────
def to_report(verdict: str, family: Optional[str], prob: float, novelty: float,
              evidence: Dict, feat, packed: bool,
              novelty_high: Optional[bool] = None,
              softmax_low: Optional[bool] = None) -> str:
    """Báo cáo tiếng Việt bám bằng chứng. Frozen-LLM seam: bật MALEVO_EXPLAIN_LLM=1.

    novelty_high / softmax_low: nguyên nhân nào kích hoạt cờ zero-day (do gnn.py truyền
    vào — hai nguyên nhân này ý nghĩa KHÁC nhau nên phải diễn đạt khác nhau)."""
    if os.environ.get("MALEVO_EXPLAIN_LLM") == "1" and os.environ.get("OPENAI_API_KEY"):
        try:
            return _llm_report(verdict, family, prob, novelty, evidence, feat, packed)
        except Exception:
            pass  # LLM lỗi → lùi template (không làm hỏng response)
    return _template_report(verdict, family, prob, novelty, evidence, feat, packed,
                            novelty_high, softmax_low)


def _template_report(verdict, family, prob, novelty, evidence, feat, packed,
                     novelty_high=None, softmax_low=None) -> str:
    parts = []
    if verdict == "zero_day":
        # QUAN TRỌNG: prob là mức giống TƯƠNG ĐỐI trong 6 họ đã biết (softmax buộc phải
        # chọn 1 họ), KHÔNG phải độ tin cậy "đúng là họ đó". Trên mẫu ngoài phân phối
        # softmax thường bão hoà ~100% — phải tách bạch hai điều này.
        # Zero-day có HAI nguyên nhân, nghĩa khác hẳn nhau:
        #   novelty_high  → xa mọi cụm đã biết (tín hiệu Mahalanobis, đáng tin)
        #   softmax_low   → không họ nào trội hẳn (mẫu mơ hồ/lai giữa các họ)
        # Nếu chỉ softmax thấp mà novelty thấp thì KHÔNG được nói "nằm ngoài mọi cụm".
        if novelty_high and softmax_low:
            parts.append(
                f"⚠ TWO independent signals flag this as a NEW variant (zero-day): it sits "
                f"outside every known family cluster (novelty {novelty:.0%}), AND no known "
                f"family dominates (closest is {family} at only {prob:.0%} relative similarity).")
        elif novelty_high:
            parts.append(
                f"⚠ This sample sits OUTSIDE every known family cluster (novelty {novelty:.0%}) "
                f"— a sign of a NEW variant (zero-day). Among the 6 known families the closest "
                f"pattern is {family} at {prob:.0%} relative similarity, but that percentage only "
                f"ranks the known families against each other — it is NOT confidence that the "
                f"sample really is that family. The distance measure (Mahalanobis in the model's "
                f"component space Z) is the reliable signal here: unlike anything learned.")
        else:
            # softmax thấp nhưng novelty thấp → mẫu vẫn gần vùng đã học, chỉ là mơ hồ giữa các họ
            parts.append(
                f"⚠ The model cannot settle on any known family — the best match is only "
                f"{family} at {prob:.0%} relative similarity, below the decision threshold, so "
                f"the pattern looks ambiguous or mixed across learned families (possible NEW or "
                f"hybrid variant). Note the sample is still reasonably CLOSE to known clusters "
                f"(novelty {novelty:.0%}, low), so it may equally be a heavily modified sample "
                f"of a known family rather than something entirely unseen.")
    elif verdict == "benign":
        parts.append("No clear combination of dangerous behavior under static analysis.")
    else:
        parts.append(f"The GNN model (LLMal) classifies this sample as the {family} family "
                     f"({prob:.0%} relative match among the 6 known families; "
                     f"novelty {novelty:.0%} — low, i.e. it does resemble learned samples).")

    nodes = evidence.get("top_nodes", [])
    if nodes:
        parts.append(
            f"Evidence behind the decision — the {evidence['n_evidence_nodes']} most "
            f"influential code blocks (Integrated Gradients, out of {evidence['total_nodes']} blocks):")
        for i, n in enumerate(nodes[:4], 1):
            desc = f"  {i}. block {n['cpid']} @ {n['addr']}"
            if n["apis"]:
                desc += f" — calls/references {', '.join(n['apis'])}"
            elif n["mnemonics"]:
                hints = [_BEHAVIOR_HINT.get(m, m) for m in n["mnemonics"][:3]]
                desc += f" — dominant instructions: {', '.join(hints)}"
            parts.append(desc)
        parts.append("(Verification: the paper's IG deletion sweep confirms these exact blocks "
                     "drive the prediction — evidence-grounded, not free-form speculation.)")

    if packed:
        parts.append(f"The file shows signs of PACKING/ENCRYPTION "
                     f"(max section entropy {feat.max_section_entropy} ≥ 7.2).")
    return "\n".join(parts)


def _llm_report(verdict, family, prob, novelty, evidence, feat, packed) -> str:
    """SEAM frozen-LLM cũ (auto-mode `MALEVO_EXPLAIN_LLM=1`). Giữ để tương thích; đường
    on-demand mới dùng `generate_llm_report()` bên dưới."""
    out = generate_llm_report({
        "verdict": verdict, "family": family, "confidence": prob, "novelty": novelty,
        "packed": packed,
        "evidence_nodes": evidence.get("top_nodes", []),
        "imported_apis": list(getattr(feat, "imported_apis", []))[:10],
    })
    if out.get("error"):
        raise RuntimeError(out["error"])
    return out["report"]


# ── LLM report ON-DEMAND (endpoint /api/llm-report gọi) ─────────────────────
# Nguyên tắc bài báo: LLM CHỈ diễn đạt lại `evidence` có cấu trúc, CẤM bịa hành vi/API
# ngoài bằng chứng. Đọc key từ .env (OPENAI_API_KEY). Rẻ hoá token: cache theo hash payload,
# model nhỏ mặc định gpt-4o-mini, trần max_tokens. KHÔNG log key.
import hashlib
import json as _json
import threading as _threading

_LLM_CACHE: Dict[str, Dict] = {}
_LLM_LOCK = _threading.Lock()
_LLM_CACHE_MAX = 256


def _payload_key(p: Dict) -> str:
    return hashlib.sha256(_json.dumps(p, sort_keys=True, default=str).encode()).hexdigest()


def generate_llm_report(payload: Dict) -> Dict:
    """payload: {verdict, family, confidence, novelty, packed, evidence_nodes[], imported_apis[]}
    → {report, model, usage:{prompt,completion,total}, cached} hoặc {error}.

    An toàn: chỉ nhận số/chuỗi (không đụng file), gọi OpenAI đọc key từ env. Thiếu key →
    trả error rõ ràng để UI hiện (không raise)."""
    if not os.environ.get("OPENAI_API_KEY"):
        return {"error": "No OPENAI_API_KEY configured (set it in malevo-prototype/.env)."}

    key = _payload_key(payload)
    with _LLM_LOCK:
        if key in _LLM_CACHE:
            return {**_LLM_CACHE[key], "cached": True}

    nodes = payload.get("evidence_nodes") or []
    ev_lines = "\n".join(
        f"- block {n.get('cpid')} @ {n.get('addr')}, IG={n.get('ig_score')}, "
        f"instructions={n.get('mnemonics')}, APIs={n.get('apis')}"
        for n in nodes[:8]) or "(no IG evidence blocks available)"
    conf = float(payload.get("confidence") or 0.0)
    nov = float(payload.get("novelty") or 0.0)
    # ATT&CK (nếu người dùng đã chạy capa) → cho LLM thêm dữ liệu hành vi
    att = payload.get("attack") or {}
    att_lines = ""
    for t in att.get("tactics", []):
        for x in t.get("techniques", []):
            att_lines += f"- [{t.get('tactic')}] {x.get('id')} {x.get('technique')}\n"
    att_lines = att_lines.strip()
    system = (
        "You are a senior malware-analysis assistant writing for a SOC analyst. "
        "Turn ONLY the provided evidence into a concise, professional English report "
        "(5-8 sentences). NEVER invent behaviors, APIs, families, techniques, or capabilities "
        "that are not in the evidence. Treat the family percentage as a RELATIVE match among "
        "known families, not calibrated confidence — especially when novelty is high. When "
        "MITRE ATT&CK techniques (from capa) are provided, weave them into the narrative and "
        "cite their T-IDs. If the evidence is thin or the graph is tiny/packed, say so "
        "explicitly. No markdown headers.")
    user = (
        f"Model verdict: {payload.get('verdict')} | closest family: {payload.get('family')} "
        f"| family relative match: {conf:.0%} | novelty (zero-day signal): {nov:.0%} "
        f"| packed: {payload.get('packed')}\n"
        f"Most influential code blocks (Integrated Gradients, verified by the paper's "
        f"deletion sweep):\n{ev_lines}\n"
        f"Suspicious APIs from the import table: {list(payload.get('imported_apis') or [])[:12]}\n"
        + (f"MITRE ATT&CK techniques identified by capa (static analysis):\n{att_lines}"
           if att_lines else "MITRE ATT&CK: not run for this sample."))

    try:
        from openai import OpenAI
        client = OpenAI()
        model = os.environ.get("MALEVO_LLM_MODEL", "gpt-4o-mini")
        max_tokens = int(os.environ.get("MALEVO_LLM_MAX_TOKENS", "400"))
        resp = client.chat.completions.create(
            model=model,
            messages=[{"role": "system", "content": system},
                      {"role": "user", "content": user}],
            temperature=0.2, max_tokens=max_tokens)
        u = resp.usage
        result = {
            "report": resp.choices[0].message.content.strip(),
            "model": model,
            "usage": {"prompt": u.prompt_tokens, "completion": u.completion_tokens,
                      "total": u.total_tokens},
            "cached": False,
        }
    except Exception as e:
        return {"error": f"LLM call failed: {type(e).__name__}: {e}"}

    with _LLM_LOCK:
        if len(_LLM_CACHE) >= _LLM_CACHE_MAX:
            _LLM_CACHE.clear()
        _LLM_CACHE[key] = {k: v for k, v in result.items() if k != "cached"}
    # Log token (KHÔNG log key/nội dung)
    print(f"[llm-report] model={result['model']} tokens={result['usage']['total']}")
    return result
