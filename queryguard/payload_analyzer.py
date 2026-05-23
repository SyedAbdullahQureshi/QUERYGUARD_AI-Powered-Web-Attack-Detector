from __future__ import annotations

import json
import math
import re
from pathlib import Path
from typing import Any, Dict, List, Tuple
from urllib.parse import urlparse

import numpy as np

ATTACK_TYPES = ["SQLI", "XSS", "LFI", "RFI", "SSRF", "RCE"]


class PayloadAnalyzer:
    def __init__(self, patterns_path: str | Path) -> None:
        self.patterns_path = Path(patterns_path)
        self.patterns = self._load_patterns(self.patterns_path)
        self.compiled = {
            attack_type: [re.compile(p, re.IGNORECASE) for p in regex_list]
            for attack_type, regex_list in self.patterns.items()
        }

    @staticmethod
    def _load_patterns(path: Path) -> Dict[str, List[str]]:
        with path.open("r", encoding="utf-8") as fp:
            data = json.load(fp)

        normalized: Dict[str, List[str]] = {}
        for attack in ATTACK_TYPES:
            normalized[attack] = data.get(attack, [])
        return normalized

    @staticmethod
    def _flatten_payload(request_payload: Dict[str, Any]) -> str:
        parts: List[str] = []
        raw_url = str(request_payload.get("url", ""))
        parsed = urlparse(raw_url)
        url_component = f"{parsed.path}?{parsed.query}" if parsed.query else parsed.path
        if url_component:
            parts.append(url_component)

        for key in ("method",):
            value = request_payload.get(key)
            if value is not None:
                parts.append(str(value))

        for group_key in ("params", "headers", "cookies", "body"):
            value = request_payload.get(group_key, "")
            parts.append(json.dumps(value, ensure_ascii=True, sort_keys=True, default=str))

        return " ".join(parts)

    @staticmethod
    def _entropy(text: str) -> float:
        if not text:
            return 0.0

        frequency: Dict[str, int] = {}
        for ch in text:
            frequency[ch] = frequency.get(ch, 0) + 1

        entropy = 0.0
        length = len(text)
        for count in frequency.values():
            p = count / length
            entropy -= p * math.log2(p)
        return entropy

    def analyze(self, request_payload: Dict[str, Any]) -> Tuple[np.ndarray, List[str]]:
        text = self._flatten_payload(request_payload)

        payload_length = len(text)
        special_char_count = sum(1 for ch in text if not ch.isalnum() and not ch.isspace())

        keyword_hits = 0
        pattern_flags: List[int] = []
        matched_patterns: List[str] = []

        for attack_type in ATTACK_TYPES:
            regex_list = self.compiled.get(attack_type, [])
            matched_any = False

            for regex in regex_list:
                if regex.search(text):
                    matched_any = True
                    keyword_hits += 1

            pattern_flags.append(1 if matched_any else 0)
            if matched_any:
                matched_patterns.append(attack_type)

        entropy_score = self._entropy(text)

        vector = np.array(
            [payload_length, special_char_count, keyword_hits, entropy_score, *pattern_flags],
            dtype=float,
        )
        return vector, matched_patterns
