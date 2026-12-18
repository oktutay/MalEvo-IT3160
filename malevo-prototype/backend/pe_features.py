# -*- coding: utf-8 -*-
"""Trích đặc trưng tĩnh từ tập tin PE bằng LIEF (KHÔNG thực thi file).

Đây là phần "thật" của prototype: mọi đặc trưng đều đọc trực tiếp từ binary.
"""
from __future__ import annotations
import math
from dataclasses import dataclass, field
from typing import List, Dict

try:
    import lief
    lief.logging.disable()
    HAS_LIEF = True
except Exception:  # pragma: no cover
    HAS_LIEF = False


def _entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    n = len(data)
    ent = 0.0
    for c in counts:
        if c:
            p = c / n
            ent -= p * math.log2(p)
    return round(ent, 3)


@dataclass
class PEFeatures:
    filename: str
    is_pe: bool = False
    is_dll: bool = False
    n_sections: int = 0
    n_imports: int = 0
    imported_dlls: List[str] = field(default_factory=list)
    imported_apis: List[str] = field(default_factory=list)
    max_section_entropy: float = 0.0
    avg_section_entropy: float = 0.0
    has_high_entropy_section: bool = False  # dấu hiệu đóng gói/mã hóa
    error: str = ""

    def to_dict(self) -> Dict:
        return {
            "filename": self.filename,
            "is_pe": self.is_pe,
            "is_dll": self.is_dll,
            "n_sections": self.n_sections,
            "n_imports": self.n_imports,
            "imported_dlls": self.imported_dlls,
            "imported_apis": self.imported_apis[:200],
            "max_section_entropy": self.max_section_entropy,
            "avg_section_entropy": self.avg_section_entropy,
            "has_high_entropy_section": self.has_high_entropy_section,
            "error": self.error,
        }


def extract(path: str, filename: str | None = None) -> PEFeatures:
    fn = filename or path
    feat = PEFeatures(filename=fn)
    if not HAS_LIEF:
        feat.error = "LIEF library not installed (pip install lief)."
        return feat
    try:
        binary = lief.parse(path)
    except Exception as e:  # pragma: no cover
        feat.error = f"Could not parse: {e}"
        return feat

    if binary is None or not isinstance(binary, lief.PE.Binary):
        feat.error = "Not a valid PE file (Windows .exe/.dll)."
        return feat

    feat.is_pe = True
    try:
        feat.is_dll = binary.header.has_characteristic(lief.PE.Header.CHARACTERISTICS.DLL)
    except Exception:
        feat.is_dll = False

    # Sections + entropy
    ents = []
    for s in binary.sections:
        try:
            content = bytes(s.content)
        except Exception:
            content = b""
        e = _entropy(content)
        ents.append(e)
    feat.n_sections = len(binary.sections)
    if ents:
        feat.max_section_entropy = max(ents)
        feat.avg_section_entropy = round(sum(ents) / len(ents), 3)
        feat.has_high_entropy_section = feat.max_section_entropy >= 7.2

    # Imports
    dlls, apis = [], []
    try:
        for imp in binary.imports:
            dlls.append(imp.name)
            for entry in imp.entries:
                if entry.name:
                    apis.append(entry.name)
    except Exception:
        pass
    feat.imported_dlls = sorted(set(dlls))
    feat.imported_apis = sorted(set(apis))
    feat.n_imports = len(feat.imported_apis)
    return feat
