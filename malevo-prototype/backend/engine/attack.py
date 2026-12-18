# -*- coding: utf-8 -*-
"""Ánh xạ MITRE ATT&CK bằng capa (Mandiant/FLARE) — chạy CÔ LẬP qua subprocess.

Vì sao subprocess: capa kéo theo `vivisect`/`smda` dễ xung đột với env torch/PyG của
engine chính, nên cài capa ở môi trường riêng (`uv tool install flare-capa`) và gọi qua
CLI. Engine chính không import capa → không đụng dependency.

AN TOÀN: capa phân tích TĨNH (disassemble bằng vivisect, KHÔNG thực thi file) — khớp
quy tắc an toàn của dự án (chỉ phân tích tĩnh). Không có đường execute mẫu ở đây.

Cấu hình (env, đều có mặc định):
    MALEVO_CAPA_BIN     đường dẫn binary capa (mặc định: tự dò uv-tools / PATH / ~/.local)
    MALEVO_CAPA_RULES   thư mục rules (mặc định: vendor/capa/rules)
    MALEVO_CAPA_SIGS    thư mục FLIRT sigs (mặc định: vendor/capa/sigs, có thể rỗng)
    MALEVO_CAPA_TIMEOUT giây tối đa cho một lần chạy (mặc định 120)
"""
from __future__ import annotations

import json
import os
import pathlib
import shutil
import subprocess
from collections import OrderedDict
from typing import Dict, List, Optional

_PROTO_ROOT = pathlib.Path(__file__).resolve().parents[2]  # malevo-prototype/
_VENDOR = _PROTO_ROOT / "vendor" / "capa"


def _resolve_bin() -> Optional[str]:
    """Dò binary capa: env → PATH → uv-tools (kể cả trong snap) → ~/.local/bin."""
    forced = os.environ.get("MALEVO_CAPA_BIN")
    if forced and pathlib.Path(forced).is_file():
        return forced
    which = shutil.which("capa")
    if which:
        return which
    home = pathlib.Path.home()
    candidates: List[pathlib.Path] = [
        home / ".local/share/uv/tools/flare-capa/bin/capa",
        home / ".local/bin/capa",
    ]
    # uv-tools có thể nằm sâu trong snap (vd. ~/snap/code/251/.local/...) — glob đệ quy,
    # giới hạn dưới ~/snap để không quét cả home.
    snap = home / "snap"
    if snap.is_dir():
        candidates += list(snap.glob("**/uv/tools/flare-capa/bin/capa"))
    for p in candidates:
        rp = pathlib.Path(os.path.realpath(p))
        if rp.is_file():
            return str(rp)
    return None


def _rules_dir() -> pathlib.Path:
    return pathlib.Path(os.environ.get("MALEVO_CAPA_RULES", str(_VENDOR / "rules")))


def _sigs_dir() -> pathlib.Path:
    return pathlib.Path(os.environ.get("MALEVO_CAPA_SIGS", str(_VENDOR / "sigs")))


def available() -> bool:
    """capa dùng được? (có binary + rules)."""
    return _resolve_bin() is not None and _rules_dir().is_dir()


def _parse_attack(capa_json: Dict) -> Dict:
    """capa JSON → {tactics:[{tactic, techniques:[{id, technique, subtechnique, rules[]}]}],
    mbc:[...], n_rules, n_techniques}. Gom theo tactic, dedup technique, kèm rule làm bằng chứng."""
    rules = capa_json.get("rules", {})
    # tactic -> (id, technique, sub) -> set(rule_name)
    by_tactic: "OrderedDict[str, OrderedDict]" = OrderedDict()
    mbc_map: "OrderedDict[tuple, set]" = OrderedDict()
    for name, r in rules.items():
        meta = r.get("meta", {})
        rule_name = meta.get("name", name)
        for a in meta.get("attack", []):
            tactic = a.get("tactic") or "Other"
            tech = a.get("technique") or ""
            sub = a.get("subtechnique") or ""
            tid = a.get("id") or ""
            key = (tid, tech, sub)
            by_tactic.setdefault(tactic, OrderedDict()).setdefault(key, set()).add(rule_name)
        for m in meta.get("mbc", []):
            key = (m.get("id") or "", m.get("objective") or "", m.get("behavior") or "")
            mbc_map.setdefault(key, set()).add(rule_name)

    tactics = []
    n_tech = 0
    for tactic, techs in by_tactic.items():
        items = []
        for (tid, tech, sub), rnames in techs.items():
            items.append({"id": tid, "technique": tech, "subtechnique": sub,
                          "rules": sorted(rnames)})
            n_tech += 1
        tactics.append({"tactic": tactic, "techniques": items})
    mbc = [{"id": i, "objective": o, "behavior": b, "rules": sorted(rn)}
           for (i, o, b), rn in mbc_map.items()]
    # Danh sách rule khớp (để hiện "capabilities" ngoài ATT&CK)
    capabilities = sorted({r.get("meta", {}).get("name", n) for n, r in rules.items()})
    return {"tactics": tactics, "mbc": mbc, "capabilities": capabilities,
            "n_rules": len(rules), "n_techniques": n_tech}


def run_capa(file_path: str) -> Dict:
    """Chạy capa trên MỘT file PE (tĩnh) → dict ATT&CK. Lỗi → {error}."""
    binary = _resolve_bin()
    if not binary:
        return {"error": "capa not installed (uv tool install flare-capa) — see vendor/capa/README."}
    rules = _rules_dir()
    if not rules.is_dir():
        return {"error": f"capa rules not found at {rules} — see vendor/capa/README."}
    sigs = _sigs_dir()
    sigs.mkdir(parents=True, exist_ok=True)  # rỗng vẫn hợp lệ (không lọc lib-func)
    timeout = int(os.environ.get("MALEVO_CAPA_TIMEOUT", "120"))

    cmd = [binary, "-j", "-r", str(rules), "-s", str(sigs), file_path]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return {"error": f"capa timed out after {timeout}s (file may be too large/packed)."}
    except Exception as e:
        return {"error": f"capa failed to run: {type(e).__name__}: {e}"}
    if proc.returncode != 0 or not proc.stdout.strip():
        tail = (proc.stderr or "").strip().splitlines()[-1:] or ["unknown error"]
        return {"error": f"capa exited {proc.returncode}: {tail[0]}"}
    try:
        data = json.loads(proc.stdout)
    except json.JSONDecodeError:
        return {"error": "capa output was not valid JSON."}
    out = _parse_attack(data)
    out["engine"] = "capa"
    return out
