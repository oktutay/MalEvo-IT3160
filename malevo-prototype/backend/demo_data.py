# -*- coding: utf-8 -*-
"""Dữ liệu cho thí nghiệm "du hành thời gian" và "cây tiến hóa".

Chuỗi hiển thị cho người dùng đã chuyển sang English (17/7); docstring/comment nội bộ giữ
tiếng Việt. Số mặc định lấy từ kết quả công bố trong bài báo LLMal (bộ MalwareDrift);
thay bằng số eval thật (drift JE02 79.50→67.35) khi cập nhật tab.
"""

TIME_TRAVEL = {
    "note": "Figures from the MalwareDrift benchmark (LLMal paper). Replace with real "
            "training results when ready.",
    "models": [
        {
            "name": "IMCFN (strongest baseline)",
            "color": "#e34948",
            "pre_drift_f1": 79.49,
            "post_drift_f1": 49.53,
        },
        {
            "name": "MalEvo",
            "color": "#2a78d6",
            "pre_drift_f1": 81.05,
            "post_drift_f1": 69.43,
        },
    ],
    "highlight": {
        "malevo_drop": 11.62,
        "baseline_avg_drop": 32.23,
        "lead_over_best_baseline": 19.90,
    },
}

# Hồ sơ hành vi mẫu cho DEMO offline (không phải mã độc thật — chỉ là danh sách API
# và entropy giả lập, chạy qua đúng bộ phát hiện để minh họa kết quả trên sân khấu).
DEMO_PROFILES = {
    "benign": {
        "title": "Benign application",
        "imported_dlls": ["kernel32.dll", "user32.dll", "msvcrt.dll"],
        "imported_apis": ["CreateFileA", "ReadFile", "WriteFile", "CloseHandle",
                           "GetModuleHandleA", "MessageBoxA", "GetCommandLineA",
                           "printf", "malloc", "free"],
        "max_section_entropy": 5.4,
    },
    "njrat": {
        "title": "njRAT-like sample (RAT)",
        "imported_dlls": ["kernel32.dll", "user32.dll", "ws2_32.dll", "advapi32.dll"],
        "imported_apis": ["GetKeyState", "SetWindowsHookExA", "GetForegroundWindow",
                           "RegSetValueExA", "WSAStartup", "send", "recv",
                           "CreateProcessA", "GetClipboardData"],
        "max_section_entropy": 6.3,
    },
    "ransomware": {
        "title": "Ransomware-like sample",
        "imported_dlls": ["kernel32.dll", "advapi32.dll"],
        "imported_apis": ["CryptAcquireContextA", "CryptGenKey", "CryptEncrypt",
                           "FindFirstFileA", "FindNextFileA", "MoveFileA",
                           "DeleteFileA", "GetLogicalDrives"],
        "max_section_entropy": 6.8,
    },
    "zero_day": {
        "title": "NEW variant (zero-day) — mixed multi-family behavior",
        "imported_dlls": ["kernel32.dll", "advapi32.dll"],
        "imported_apis": ["VirtualAlloc", "WriteProcessMemory", "GetKeyState",
                           "CryptEncrypt", "IsDebuggerPresent", "GetTickCount"],
        "max_section_entropy": 7.6,  # đóng gói/mã hóa
    },
}


def build_demo_features(profile_key: str):
    """Tạo đối tượng PEFeatures từ một hồ sơ mẫu để chạy qua detector.analyze()."""
    from .pe_features import PEFeatures
    p = DEMO_PROFILES[profile_key]
    apis = sorted(set(p["imported_apis"]))
    feat = PEFeatures(filename=f"[DEMO] {p['title']}")
    feat.is_pe = True
    feat.is_dll = False
    feat.imported_dlls = p["imported_dlls"]
    feat.imported_apis = apis
    feat.n_imports = len(apis)
    feat.n_sections = 4
    feat.max_section_entropy = p["max_section_entropy"]
    feat.avg_section_entropy = round(p["max_section_entropy"] - 1.2, 2)
    feat.has_high_entropy_section = p["max_section_entropy"] >= 7.2
    return feat


# Cây tiến hóa: mỗi họ có các mốc biến thể theo năm; "new" = biến thể mới phát hiện.
# alert level = "high" / "medium" (dùng luôn làm CSS class ở frontend).
EVOLUTION = {
    "families": [
        {
            "family": "Trickbot",
            "variants": [
                {"year": 2016, "label": "Trickbot v1 (banker)", "new": False},
                {"year": 2018, "label": "+ SMB spreading module", "new": False},
                {"year": 2020, "label": "+ anti-analysis", "new": False},
                {"year": 2024, "label": "Cobalt Strike loader variant", "new": True},
            ],
        },
        {
            "family": "njRAT",
            "variants": [
                {"year": 2015, "label": "Basic njRAT", "new": False},
                {"year": 2019, "label": "+ AV evasion", "new": False},
                {"year": 2023, "label": "Packed .NET variant", "new": True},
            ],
        },
        {
            "family": "IcedID",
            "variants": [
                {"year": 2017, "label": "IcedID loader", "new": False},
                {"year": 2021, "label": "+ process injection", "new": False},
                {"year": 2025, "label": "New variant (zero-day)", "new": True},
            ],
        },
    ],
    "alerts": [
        {"family": "IcedID", "level": "high",
         "msg": "A previously unseen variant was detected — no AV signature yet."},
        {"family": "Trickbot", "level": "medium",
         "msg": "This malware lineage is mutating fast over the last 30 days."},
    ],
}
