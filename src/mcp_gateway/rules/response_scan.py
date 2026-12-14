"""ResponseScanRule: field-aware dual-channel PII masking & prompt-injection tagging."""

from __future__ import annotations

import json
import re
from collections import Counter
from typing import Any

from src.shared.config import AppConfig
from src.shared.ports import PolicyContext
from src.shared.schemas import AuditDecision, PolicyDecision

PiiCounter = Counter[tuple[str, str]]


def is_luhn_valid(candidate: str) -> bool:
    """Return True when ASCII digits (spaces/hyphens stripped) form a valid 13-19 digit Luhn PAN."""
    digits = candidate.replace(" ", "").replace("-", "")
    if not (13 <= len(digits) <= 19) or not (digits.isascii() and digits.isdigit()):
        return False
    total = 0
    for idx, ch in enumerate(reversed(digits)):
        d = int(ch)
        if idx % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


class ResponseScanRule:
    """Scans MCP tool results for PII in free-text fields and indirect prompt-injection markers."""

    name = "response_scan"

    def __init__(self, cfg: AppConfig) -> None:
        mg = cfg.mcp_gateway
        self._scan_fields = frozenset(mg.pii_scan_fields)
        self._card_re = re.compile(mg.pii_patterns.card_candidate_regex)
        self._ssn_re = re.compile(mg.pii_patterns.ssn_regex)
        self._email_re = re.compile(mg.pii_patterns.email_regex)
        self._injection_res = [re.compile(pat, re.IGNORECASE) for pat in mg.injection_marker_patterns]

    def _scan_cards_iterative(self, text: str, counts: PiiCounter) -> str:
        """Iteratively scan Luhn cards, advancing only past a rejected number prefix."""
        out: list[str] = []
        pos = 0
        text_len = len(text)
        while pos < text_len:
            match = self._card_re.search(text, pos)
            if match is None:
                out.append(text[pos:])
                break
            candidate = match.group(0)
            if is_luhn_valid(candidate):
                out.append(text[pos : match.start()])
                out.append("[REDACTED:CARD]")
                counts[("CARD", candidate.replace(" ", "").replace("-", ""))] += 1
                pos = match.end()
                continue

            # If candidate combined a valid space-separated PAN with trailing short digits (e.g. CVV),
            # check longest space-delimited prefix at match.start() before advancing.
            prefix_redacted = False
            split_idx = candidate.rfind(" ")
            while split_idx > 0:
                prefix = candidate[:split_idx]
                if self._card_re.fullmatch(prefix) is not None and is_luhn_valid(prefix):
                    out.append(text[pos : match.start()])
                    out.append("[REDACTED:CARD]")
                    counts[("CARD", prefix.replace(" ", "").replace("-", ""))] += 1
                    pos = match.start() + len(prefix)
                    prefix_redacted = True
                    break
                split_idx = candidate.rfind(" ", 0, split_idx)
            if prefix_redacted:
                continue

            next_pos = match.start() + 1
            while next_pos < match.end() and text[next_pos].isdigit():
                next_pos += 1
            out.append(text[pos:next_pos])
            pos = next_pos
        return "".join(out)

    def _scan_text(self, text: str) -> tuple[str, PiiCounter, set[str]]:
        flags: set[str] = set()
        for rx in self._injection_res:
            for match in rx.finditer(text):
                normalized = re.sub(r"\s+", " ", match.group(0).strip().lower())
                if normalized:
                    flags.add(normalized)

        counts: PiiCounter = Counter()

        def _replace_email(match: re.Match[str]) -> str:
            counts[("EMAIL", match.group(0).lower())] += 1
            return "[REDACTED:EMAIL]"

        def _replace_ssn(match: re.Match[str]) -> str:
            counts[("SSN", match.group(0))] += 1
            return "[REDACTED:SSN]"

        # Run email and SSN masking BEFORE card detection so adjacent tokens never merge or corrupt.
        sanitized = self._email_re.sub(_replace_email, text)
        sanitized = self._ssn_re.sub(_replace_ssn, sanitized)
        sanitized = self._scan_cards_iterative(sanitized, counts)
        return sanitized, counts, flags

    def _scan_json_value(self, value: Any, *, scan_active: bool) -> tuple[Any, PiiCounter, set[str]]:
        if isinstance(value, str):
            if not scan_active:
                return value, Counter(), set()
            return self._scan_text(value)
        if isinstance(value, list):
            out_list: list[Any] = []
            total_counts: PiiCounter = Counter()
            all_flags: set[str] = set()
            for item in value:
                new_item, item_counts, item_flags = self._scan_json_value(
                    item, scan_active=scan_active
                )
                out_list.append(new_item)
                total_counts += item_counts
                all_flags |= item_flags
            return out_list, total_counts, all_flags
        if isinstance(value, dict):
            out_dict: dict[str, Any] = {}
            total_counts = Counter()
            all_flags = set()
            for key, item in value.items():
                child_active = (
                    True
                    if isinstance(key, str) and key in self._scan_fields
                    else scan_active
                )
                new_item, item_counts, item_flags = self._scan_json_value(
                    item, scan_active=child_active
                )
                out_dict[key] = new_item
                total_counts += item_counts
                all_flags |= item_flags
            return out_dict, total_counts, all_flags
        return value, Counter(), set()

    def _scan_text_block(self, raw_text: str) -> tuple[str, PiiCounter, set[str]]:
        try:
            parsed = json.loads(raw_text)
        except (ValueError, TypeError):
            return self._scan_text(raw_text)

        if isinstance(parsed, (dict, list)):
            sanitized_obj, counts, flags = self._scan_json_value(parsed, scan_active=False)
            return json.dumps(sanitized_obj, ensure_ascii=False), counts, flags
        if isinstance(parsed, str):
            sanitized_str, counts, flags = self._scan_text(parsed)
            return json.dumps(sanitized_str, ensure_ascii=False), counts, flags
        return self._scan_text(raw_text)

    async def evaluate(self, ctx: PolicyContext) -> PolicyDecision | None:
        if ctx.raw_result is None:
            return None

        sanitized_result = dict(ctx.raw_result)
        sc_counts: PiiCounter = Counter()
        sc_flags: set[str] = set()
        if "structuredContent" in sanitized_result and sanitized_result["structuredContent"] is not None:
            sanitized_sc, sc_counts, sc_flags = self._scan_json_value(
                sanitized_result["structuredContent"], scan_active=False
            )
            sanitized_result["structuredContent"] = sanitized_sc

        text_counts: PiiCounter = Counter()
        text_flags: set[str] = set()
        raw_content = sanitized_result.get("content")
        if isinstance(raw_content, list):
            new_content: list[Any] = []
            for block in raw_content:
                if (
                    isinstance(block, dict)
                    and block.get("type") == "text"
                    and isinstance(block.get("text"), str)
                ):
                    sanitized_text, blk_counts, blk_flags = self._scan_text_block(block["text"])
                    new_block = dict(block)
                    new_block["text"] = sanitized_text
                    new_content.append(new_block)
                    text_counts += blk_counts
                    text_flags |= blk_flags
                else:
                    new_content.append(block)
            sanitized_result["content"] = new_content

        # Elementwise multiset union avoids double-counting mirrors while preserving disjoint detections.
        pii_redacted_count = sum((sc_counts | text_counts).values())
        injection_flags = sorted(sc_flags | text_flags)

        ctx.raw_result = sanitized_result
        ctx.metadata["pii_redacted_count"] = pii_redacted_count
        ctx.metadata["injection_flags"] = injection_flags
        return PolicyDecision(
            allowed=True,
            decision=AuditDecision.ALLOW,
            reason_code="RESPONSE_SCAN_OK",
        )
