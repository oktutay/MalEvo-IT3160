# -*- coding: utf-8 -*-
"""Bộ phát hiện & phân loại mã độc CÓ GIẢI THÍCH (phiên bản prototype).

Lưu ý quan trọng về phạm vi:
- Phiên bản đầy đủ (theo bài báo LLMal) dùng đồ thị thực thi CEG + PalmTree + GAT
  + tách rời đặc trưng HSIC + Integrated Gradients. Phần đó cần huấn luyện trên
  GPU với bộ dữ liệu lớn (MalwareBazaar/MalwareDrift) — xem scripts/train_drift_model.py.
- Prototype này minh họa LUỒNG đầu-cuối bằng một bộ luật heuristic chạy trên
  ĐẶC TRƯNG THẬT trích từ PE (imports, entropy). Mỗi kết luận đều kèm bằng chứng
  cụ thể, đúng tinh thần "giải thích bám vào bằng chứng" của bài báo.
"""
from __future__ import annotations
from typing import Dict, List, Tuple
from .pe_features import PEFeatures

# Chữ ký hành vi theo họ — dựa trên các API tiêu biểu (giống ví dụ định tính trong bài báo)
FAMILY_SIGNATURES: Dict[str, Dict] = {
    "Trickbot/IcedID (banking trojan)": {
        "apis": ["VirtualAlloc", "VirtualProtect", "WriteProcessMemory",
                  "CreateRemoteThread", "RegSetValueExA", "RegCreateKeyExA",
                  "InternetOpenA", "HttpSendRequestA", "WinHttpConnect"],
        "why": "Process injection + registry persistence + network communication (C2).",
    },
    "njRAT (Remote Access Trojan)": {
        "apis": ["GetKeyState", "SetWindowsHookExA", "GetForegroundWindow",
                  "RegSetValueExA", "WSAStartup", "send", "recv",
                  "CreateProcessA", "GetClipboardData"],
        "why": "Keylogging (keyboard hook) + remote control over sockets + persistence.",
    },
    "GuLoader/Gozi (downloader)": {
        "apis": ["URLDownloadToFileA", "InternetOpenUrlA", "WinExec",
                  "ShellExecuteA", "CreateFileA", "VirtualAlloc"],
        "why": "Downloads a payload from the Internet then runs it — downloader/stager behavior.",
    },
    "Ransomware": {
        "apis": ["CryptEncrypt", "CryptGenKey", "CryptAcquireContextA",
                  "FindFirstFileA", "FindNextFileA", "MoveFileA",
                  "DeleteFileA", "GetLogicalDrives"],
        "why": "Enumerates drives + bulk-encrypts files — ransomware hallmark.",
    },
}

# API nhạy cảm dùng cho phần giải thích & chấm điểm
SUSPICIOUS_APIS = {
    "VirtualAlloc": "Allocates executable memory (often to unpack a payload in RAM)",
    "VirtualProtect": "Changes memory permissions to executable",
    "WriteProcessMemory": "Writes into another process's memory (code injection)",
    "CreateRemoteThread": "Creates a thread in another process (code injection)",
    "RegSetValueExA": "Writes to the registry to persist across reboots (persistence)",
    "SetWindowsHookExA": "Installs a hook — commonly used for keylogging",
    "GetKeyState": "Reads keyboard state (keylogger)",
    "URLDownloadToFileA": "Downloads a file from the Internet (downloader)",
    "WinExec": "Executes a command/program",
    "CryptEncrypt": "Encrypts data (ransomware)",
    "InternetOpenA": "Opens an outbound network connection (C2)",
    "IsDebuggerPresent": "Detects a debugger (anti-analysis)",
    "GetTickCount": "Measures timing (sandbox-evasion technique)",
}


def _score_family(apis_present: set, sig: Dict) -> Tuple[float, List[str]]:
    hits = [a for a in sig["apis"] if a in apis_present]
    score = len(hits) / max(1, len(sig["apis"]))
    return score, hits


def analyze(feat: PEFeatures) -> Dict:
    """Trả về kết luận có giải thích cho một PEFeatures đã trích."""
    if not feat.is_pe:
        return {
            "verdict": "unknown",
            "label": "Could not analyze",
            "confidence": 0.0,
            "family": None,
            "zero_day": False,
            "evidence": [],
            "explanation": feat.error or "Not a valid PE file.",
        }

    apis = set(feat.imported_apis)

    # 1) Chấm điểm theo từng họ
    ranked = []
    for fam, sig in FAMILY_SIGNATURES.items():
        score, hits = _score_family(apis, sig)
        if hits:
            ranked.append((fam, score, hits, sig["why"]))
    ranked.sort(key=lambda x: x[1], reverse=True)

    # 2) Bằng chứng API nhạy cảm
    evidence = []
    for api, desc in SUSPICIOUS_APIS.items():
        if api in apis:
            evidence.append({"api": api, "meaning": desc})

    # 3) Tổng hợp điểm nghi ngờ
    susp_ratio = len(evidence) / max(1, len(SUSPICIOUS_APIS))
    packed = feat.has_high_entropy_section
    top_family, top_score, top_hits, top_why = (ranked[0] if ranked else (None, 0.0, [], ""))

    mal_score = 0.55 * top_score + 0.30 * susp_ratio + (0.15 if packed else 0.0)
    mal_score = min(0.99, round(mal_score, 3))

    is_malware = (mal_score >= 0.40) or (top_score >= 0.34) or (packed and susp_ratio >= 0.40)

    # 4) Cờ ZERO-DAY: hành vi RÕ RÀNG là mã độc NHƯNG không khớp chặt một họ nào
    #    đã biết (độ khớp họ thấp) → nghi ngờ BIẾN THỂ MỚI.
    zero_day = is_malware and top_score < 0.34 and (packed or susp_ratio >= 0.40)

    # 5) Nhãn & độ tin cậy
    if not is_malware:
        label = "Benign (no clear suspicious behavior)"
        verdict = "benign"
        confidence = round(1 - mal_score, 2)
        family = None
    elif zero_day:
        label = "MALWARE — suspected NEW variant (zero-day)"
        verdict = "zero_day"
        confidence = round(mal_score, 2)
        family = top_family + " (near match)" if top_family else "No known family"
    else:
        label = "MALWARE"
        verdict = "malware"
        confidence = round(mal_score, 2)
        family = top_family

    # 6) Giải thích ngôn ngữ tự nhiên (bám bằng chứng) — mô phỏng khâu LLM
    explanation = _build_explanation(verdict, family, top_why, evidence, packed,
                                     feat, top_hits)

    return {
        "verdict": verdict,
        "label": label,
        "confidence": confidence,
        "family": family,
        "family_ranking": [
            {"family": f, "score": round(sc, 2), "matched_apis": h}
            for f, sc, h, _ in ranked[:4]
        ],
        "zero_day": zero_day,
        "packed": packed,
        "evidence": evidence,
        "explanation": explanation,
    }


def _build_explanation(verdict, family, why, evidence, packed, feat, hits) -> str:
    parts = []
    if verdict == "benign":
        parts.append("The file shows no clear combination of dangerous behavior under static analysis.")
        if feat.imported_apis:
            parts.append(f"It uses {feat.n_imports} API functions, mostly ordinary system APIs.")
        return " ".join(parts)

    if verdict == "zero_day":
        parts.append("⚠ The file shows clear malicious behavior BUT does not closely match any "
                     "known family — a sign of a NEW variant (zero-day).")
    else:
        parts.append(f"The file exhibits behavior characteristic of the {family} family.")
    if why:
        parts.append(f"Basis: {why}")
    if packed:
        parts.append(f"The file appears PACKED/ENCRYPTED "
                     f"(max section entropy {feat.max_section_entropy} ≥ 7.2), "
                     f"commonly used to hide a payload.")
    if evidence:
        top_ev = ", ".join(e["api"] for e in evidence[:5])
        parts.append(f"Most important API calls as evidence: {top_ev}.")
    return " ".join(parts)
