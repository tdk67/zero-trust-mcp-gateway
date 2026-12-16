"""ResponseScanRule: field-aware dual-channel PII masking & prompt-injection tagging."""

from __future__ import annotations

import asyncio
import json
import re
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from typing import Any

from src.shared.config import AppConfig
from src.shared.errors import DependencyUnavailable
from src.shared.ports import PolicyContext
from src.shared.schemas import AuditDecision, PolicyDecision

PiiCounter = Counter[tuple[str, str]]
_CANDIDATE_RUN_RE = re.compile(r"(?<!\d)(?<!\d-)\d+(?:[ -]\d+)*(?!-\d)(?!\d)")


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


def _strip_seps(value: str) -> str:
    return value.replace(" ", "").replace("-", "")


class ResponseScanRule:
    """Scans MCP tool results off the event loop for free-text PII and injection markers."""

    name = "response_scan"

    def __init__(self, cfg: AppConfig) -> None:
        mg = cfg.mcp_gateway
        self._scan_fields = frozenset(mg.pii_scan_fields)
        self._card_re = re.compile(mg.pii_patterns.card_candidate_regex)
        self._ssn_re = re.compile(mg.pii_patterns.ssn_regex)
        self._email_re = re.compile(mg.pii_patterns.email_regex)
        self._injection_res = [re.compile(pat, re.IGNORECASE) for pat in mg.injection_marker_patterns]
        self._scan_timeout = float(mg.response_scan_timeout_seconds)
        self._executor = ThreadPoolExecutor(
            max_workers=mg.response_scan_max_workers, thread_name_prefix="response-scan"
        )

    async def aclose(self) -> None:
        self._executor.shutdown(wait=False)

    def _scan_space_separated_run(self, run: str, counts: PiiCounter) -> str:
        """Scan a multi-token space-separated digit run in O(T) linear bounded windows."""
        parts = run.split(" ")
        part_digits = [_strip_seps(p) for p in parts]
        n = len(parts)
        starts: list[int] = [0] * n
        ends: list[int] = [0] * n
        valid_tok: list[bool] = [pd.isascii() and pd.isdigit() for pd in part_digits]
        pref_even: list[int] = [0]
        pref_odd: list[int] = [0]
        cur_even = 0
        cur_odd = 0
        d_pos = 0
        for i, pd in enumerate(part_digits):
            starts[i] = d_pos
            if valid_tok[i]:
                for ch in pd:
                    val = ord(ch) - 48
                    dbl = val * 2
                    if dbl > 9:
                        dbl -= 9
                    if (d_pos & 1) == 0:
                        cur_even += dbl
                        cur_odd += val
                    else:
                        cur_even += val
                        cur_odd += dbl
                    pref_even.append(cur_even)
                    pref_odd.append(cur_odd)
                    d_pos += 1
            ends[i] = d_pos

        out: list[str] = []
        idx = 0

        while idx < n:
            if idx > 0:
                out.append(" ")
            if not valid_tok[idx]:
                out.append(parts[idx])
                idx += 1
                continue
            a = starts[idx]
            matched_end: int | None = None
            max_end = min(n, idx + 19)
            valid_ends: list[int] = []
            for j in range(idx, max_end):
                if not valid_tok[j]:
                    break
                b = ends[j]
                cum = b - a
                if cum > 19:
                    break
                if cum >= 13:
                    diff = (
                        (pref_even[b] - pref_even[a])
                        if (b & 1) == 0
                        else (pref_odd[b] - pref_odd[a])
                    )
                    if diff % 10 == 0:
                        valid_ends.append(j)

            for end_j in reversed(valid_ends):
                span = " ".join(parts[idx : end_j + 1])
                if self._card_re.fullmatch(span) is not None:
                    span_digits = "".join(part_digits[idx : end_j + 1])
                    out.append("[REDACTED:CARD]")
                    counts[("CARD", span_digits)] += 1
                    matched_end = end_j
                    break

            if matched_end is not None:
                idx = matched_end + 1
            else:
                out.append(parts[idx])
                idx += 1

        return "".join(out)

    def _scan_cards_linear(self, text: str, counts: PiiCounter) -> str:
        """Linear O(N) pass extracting digit runs once and validating PAN windows without backtracking."""
        out: list[str] = []
        pos = 0
        for run_match in _CANDIDATE_RUN_RE.finditer(text):
            run = run_match.group(0)
            out.append(text[pos : run_match.start()])
            pos = run_match.end()
            if " " not in run:
                digits = _strip_seps(run)
                if 13 <= len(digits) <= 19 and is_luhn_valid(digits) and self._card_re.fullmatch(run):
                    out.append("[REDACTED:CARD]")
                    counts[("CARD", digits)] += 1
                else:
                    out.append(run)
            else:
                if len(run) < 13:
                    out.append(run)
                else:
                    out.append(self._scan_space_separated_run(run, counts))
        out.append(text[pos:])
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

        sanitized = self._email_re.sub(_replace_email, text)
        sanitized = self._ssn_re.sub(_replace_ssn, sanitized)
        sanitized = self._scan_cards_linear(sanitized, counts)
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

    def _evaluate_sync(
        self, raw_result: dict[str, Any]
    ) -> tuple[dict[str, Any], int, list[str]]:
        sanitized_result = dict(raw_result)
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

        pii_redacted_count = sum((sc_counts | text_counts).values())
        injection_flags = sorted(sc_flags | text_flags)
        return sanitized_result, pii_redacted_count, injection_flags

    async def evaluate(self, ctx: PolicyContext) -> PolicyDecision | None:
        if ctx.raw_result is None:
            return None

        loop = asyncio.get_running_loop()
        try:
            sanitized_result, pii_redacted_count, injection_flags = await asyncio.wait_for(
                loop.run_in_executor(self._executor, self._evaluate_sync, ctx.raw_result),
                timeout=self._scan_timeout,
            )
        except TimeoutError as exc:
            raise DependencyUnavailable(
                f"Response security scan exceeded {self._scan_timeout}s budget",
                code="RESPONSE_SCAN_FAILED",
                public_message="Tool response failed security verification.",
            ) from exc

        ctx.raw_result = sanitized_result
        ctx.metadata["pii_redacted_count"] = pii_redacted_count
        ctx.metadata["injection_flags"] = injection_flags
        return PolicyDecision(
            allowed=True,
            decision=AuditDecision.ALLOW,
            reason_code="RESPONSE_SCAN_OK",
        )
