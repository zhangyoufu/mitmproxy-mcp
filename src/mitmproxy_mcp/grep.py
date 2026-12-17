"""Budgeted search over flows (RE2: linear time, so a hostile pattern cannot hang the server)."""

import codecs
import time
from typing import Any
lazy import threading
lazy from collections.abc import Callable, Iterable, Iterator, Sequence

import re2

from . import parts
from .meta import cut
from .parts import OUTPUT_BUDGET, json_size
lazy from .contracts import FlowState

ALL_FIELDS = ("url", "req_headers", "req_body", "resp_headers", "resp_body", "messages", "dns")
MAX_SNIPPET_MATCH = 512  # longest stretch of a match shown in a snippet
COUNT_CAP = 1000  # stop counting "more_in_field" here
MAX_NOTES = 20  # like errors: list a few, count the rest
MAX_ERRORS = 20  # e.g. a deleted flows file fails every flow: list a few, count the rest
MAX_ERROR_TEXT = 300
_CHECK_EVERY = 1024  # matches between budget checks (zero-width matches can occur at every byte)


def compile_pattern(pattern: str) -> Any:
    """RE2 syntax: (?i) for case-insensitive, \\Q...\\E for literal text."""
    if not pattern:
        raise ValueError("regex must not be empty")
    opts = re2.Options()
    opts.log_errors = False
    try:
        return re2.compile(pattern.encode("utf-8"), opts)
    except re2.error as e:
        msg = e.args[0] if e.args else e
        msg = msg.decode("utf-8", "replace") if isinstance(msg, bytes) else str(msg)
        raise ValueError(
            f"invalid RE2 pattern: {msg} (RE2 does not support backreferences or lookaround; "
            "use \\Q...\\E for literal text)"
        ) from e


def snippet(data: bytes, start: int, end: int, context: int) -> tuple[str, str]:
    """±context bytes around [start, end) as text (U+FFFD for bad bytes) or hex if mostly binary."""
    lo = max(0, start - context)
    hi = min(len(data), min(end, start + MAX_SNIPPET_MATCH) + context)
    chunk = data[lo:hi]
    if lo > 0:  # do not start in the middle of a character
        skip = 0
        while skip < 3 and skip < len(chunk) and 0x80 <= chunk[skip] < 0xC0:
            skip += 1
        chunk = chunk[skip:]
    text = codecs.getincrementaldecoder("utf-8")("replace").decode(chunk, final=hi >= len(data))
    bad = text.count("�") + sum(1 for c in text if (c < " " and c not in "\t\r\n") or "\x7f" <= c <= "\x9f")
    if text and bad * 10 > len(text) * 3:
        return chunk.hex(" "), "hex"
    return text, "text"


class _Budget:
    def __init__(
        self,
        clock: Callable[[], float],
        time_budget_s: float,
        scan_budget_bytes: int,
        cancel: threading.Event | None,
    ) -> None:
        self.clock, self.cancel = clock, cancel
        self.deadline = clock() + time_budget_s
        self.scan_budget = scan_budget_bytes
        self.scanned = 0

    def tripped(self, *, hard_only: bool = False) -> str | None:
        """hard_only: only cancellation (used so the first flow always makes progress)."""
        if self.cancel is not None and self.cancel.is_set():
            return "cancelled"
        if hard_only:
            return None
        if self.clock() >= self.deadline:
            return "time_budget"
        if self.scanned >= self.scan_budget:
            return "scan_budget"
        return None


class _Interrupted(Exception):
    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


class _Scanner:
    def __init__(self, pat: Any, per_field: int, context: int, budget: _Budget) -> None:
        self.pat, self.per_field, self.context, self.budget = pat, per_field, context, budget
        self.first = False  # scanning the first flow of the call: only cancellation stops it

    def field(
        self, flow_id: int, name: str, chunks: Iterator[tuple[int | None, bytes]]
    ) -> list[dict[str, Any]]:
        """Search the chunks of one field; at most per_field matches reported, the rest counted."""
        found: list[dict[str, Any]] = []
        extra = 0
        for index, data in chunks:
            if reason := self.budget.tripped(hard_only=self.first):  # e.g. between many messages
                raise _Interrupted(reason)
            self.budget.scanned += len(data)
            for n, m in enumerate(self.pat.finditer(data), 1):
                if n % _CHECK_EVERY == 0 and (reason := self.budget.tripped(hard_only=self.first)):
                    raise _Interrupted(reason)
                if m.end() == m.start():
                    continue
                if len(found) < self.per_field:
                    snip, enc = snippet(data, m.start(), m.end(), self.context)
                    entry: dict[str, Any] = {"id": flow_id, "field": name}
                    if index is not None:
                        entry["index"] = index
                    entry.update(
                        offset=m.start(),
                        match_length=m.end() - m.start(),
                        snippet=snip,
                        snippet_encoding=enc,
                    )
                    found.append(entry)
                else:
                    extra += 1
                    if extra >= COUNT_CAP:
                        break
            if extra >= COUNT_CAP:  # also stop going through the remaining messages
                break
        if extra and found:
            found[-1]["more_in_field"] = extra
            if extra >= COUNT_CAP:
                found[-1]["more_is_lower_bound"] = True
        return found


def _field_chunks(
    state: FlowState, name: str, max_decoded: int, notes: list[str], partial_hit: list[bool]
) -> Iterator[tuple[int | None, bytes]]:
    kind = parts.flow_type(state)
    if name == "url":
        url = parts.request_url(state)
        if url is not None:
            yield None, url.encode("utf-8", "replace")
    elif name in ("req_headers", "resp_headers"):
        msg = state.get("request" if name == "req_headers" else "response")
        if msg:
            yield None, parts.headers_text(msg).encode("utf-8", "replace")
    elif name in ("req_body", "resp_body"):
        part = "request" if name == "req_body" else "response"
        if kind in ("http", "websocket") and state.get(part):
            try:
                pb = parts.get_part(state, part, max_decoded=max_decoded)
            except ValueError as e:
                notes.append(f"{name}: {e}")
                return
            if pb.decoded_truncated:
                partial_hit[0] = True
            notes.extend(f"{name}: {n}" for n in pb.notes)
            yield None, pb.data
    elif name == "messages":
        if kind in ("websocket", "tcp", "udp"):
            for i, (_, _, payload, _, _) in enumerate(parts.iter_messages(state)):  # lazy: budgets apply
                yield i, payload
    elif name == "dns" and kind == "dns":
        yield None, parts.dns_text(state).encode("utf-8", "replace")


def grep(
    items: Iterable[tuple[int, Callable[[], FlowState]]],
    pattern: str,
    *,
    fields: Sequence[str] = ALL_FIELDS,
    max_matches: int = 50,
    per_field_matches: int = 3,
    time_budget_s: float = 10.0,
    scan_budget_bytes: int = 512 * 1024 * 1024,
    max_decoded: int = 64 * 1024 * 1024,
    context: int = 80,
    cancel: threading.Event | None = None,
    clock: Callable[[], float] = time.monotonic,
    cursor: int | None = None,
) -> dict[str, Any]:
    """Search flows in the given order (the caller passes them newest first) until done or a budget
    runs out; next_cursor is the id of the last flow fully scanned.

    A flow is atomic: if a budget trips while it is being scanned its partial matches are dropped
    and next_cursor stays at the previous flow, so resuming never loses or duplicates matches.
    The first flow of a call ignores time/scan budgets (progress guarantee), so one huge flow
    (a long message list) can overrun them; only cancellation stops it. A flow's matches are never
    split, so max_matches can be exceeded by at most one flow's matches (per_field_matches x number
    of fields). Matches stop at OUTPUT_BUDGET characters of JSON (reason size_limit; the first flow's
    matches are always returned). `cursor`: where the items start (reported back if the search stops
    before finishing any flow).
    """
    unknown = [f for f in fields if f not in ALL_FIELDS]
    if unknown:
        raise ValueError(f"unknown field(s) {unknown}; valid fields: {', '.join(ALL_FIELDS)}")
    if max_matches < 1 or per_field_matches < 1:
        raise ValueError("max_matches and per_field_matches must be >= 1")
    pat = compile_pattern(pattern)
    budget = _Budget(clock, time_budget_s, scan_budget_bytes, cancel)
    scanner = _Scanner(pat, per_field_matches, context, budget)
    wanted = [f for f in ALL_FIELDS if f in fields]

    matches: list[dict[str, Any]] = []
    errors: list[dict[str, Any]] = []
    errors_omitted = 0
    notes: list[dict[str, Any]] = []
    flows_scanned = 0
    processed = 0
    used = 0  # JSON characters of `matches`
    notes_omitted = 0
    partial: list[int] = []  # flows with a body searched only up to max_decoded
    reason: str | None = None

    def error(flow_id: int, e: Exception) -> None:
        nonlocal errors_omitted
        if len(errors) < MAX_ERRORS:
            errors.append({"id": flow_id, "error": f"{type(e).__name__}: {e}"[:MAX_ERROR_TEXT]})
        else:
            errors_omitted += 1

    for flow_id, loader in items:
        first = scanner.first = processed == 0
        reason = budget.tripped(hard_only=first)
        if reason is None and len(matches) >= max_matches:
            reason = "match_limit"
        if reason:
            break
        try:
            state = loader()
        except Exception as e:
            error(flow_id, e)
            processed += 1
            cursor = flow_id
            continue
        local: list[dict[str, Any]] = []
        local_notes: list[str] = []
        partial_hit = [False]
        try:
            for name in wanted:
                reason = budget.tripped(hard_only=first)
                if reason:
                    break
                local.extend(
                    scanner.field(
                        flow_id, name, _field_chunks(state, name, max_decoded, local_notes, partial_hit)
                    )
                )
        except _Interrupted as e:
            reason = e.reason
        except Exception as e:  # malformed state: report and move on
            error(flow_id, e)
            processed += 1
            cursor = flow_id
            reason = None
            continue
        if reason:
            break  # flow not fully scanned: drop its partial results, resume from it
        size = sum(json_size(m) + 1 for m in local)
        if matches and used + size > OUTPUT_BUDGET:
            reason = "size_limit"
            break  # this flow's matches go to the next call
        used += size
        matches.extend(local)
        if partial_hit[0]:
            partial.append(flow_id)
        for n in local_notes:
            if len(notes) < MAX_NOTES:
                notes.append({"id": flow_id, "note": cut(n, MAX_ERROR_TEXT)[0]})
            else:
                notes_omitted += 1
        flows_scanned += 1
        processed += 1
        cursor = flow_id

    result: dict[str, Any] = {
        "matches": matches,
        "flows_scanned": flows_scanned,
        "bytes_scanned": budget.scanned,
        "truncated": reason is not None,
        "next_cursor": cursor if reason is not None else None,
        "errors": errors,
    }
    if errors_omitted:
        result["errors_omitted"] = errors_omitted
    if notes:
        result["notes"] = notes
    if notes_omitted:
        result["notes_omitted"] = notes_omitted
    notices = []
    if reason is not None:
        result["reason"] = reason
        resume = f"continue with cursor={cursor}" if cursor is not None else "call again to continue"
        notices.append(
            f"[truncated: stopped after {flows_scanned} flows, {len(matches)} matches ({reason}); {resume}]"
        )
    if partial:
        # Not `truncated` (that means: continue with next_cursor): nothing resumes past the cap. Which
        # flows: the decoded_cap entries in `notes`.
        result["partial_flows"] = len(partial)
        notices.append(
            f"[partial: {len(partial)} flow(s) had a body searched only up to {max_decoded} decoded bytes "
            "(decoded_cap): matches beyond are not found; flow_export the body and search the file]"
        )
    if notices:
        result["notice"] = " ".join(notices)
    return result
