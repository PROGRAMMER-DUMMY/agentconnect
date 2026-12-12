"""Tier-1 WebVTT / SRT / Zoom & Microsoft Teams meeting transcript parser and ASR flagger."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Literal

from agentconnect.models import ITEM_MAX
from agentconnect.security.scrubber import sanitize_and_check_text

_CHUNK_MAX_CHARS = 40_000

_VTT_TIMESTAMP_RE = re.compile(
    r"^\s*(?:(\d{1,2}):)?(\d{2}):(\d{2})[.,](\d{3})\s*-->\s*(?:(\d{1,2}):)?(\d{2}):(\d{2})[.,]\d{3}"
)
_TEAMS_VOICE_RE = re.compile(r"<v\s+([^>]+)>(.*?)(?:</v>|$)", re.IGNORECASE | re.DOTALL)
_HTML_TAG_RE = re.compile(r"<[^>]+>")
_SPEAKER_PREFIX_RE = re.compile(r"^\s*([A-Za-z][A-Za-z0-9 ._()@-]{1,48}):\s+(.+)$")
_NEGATION_OR_METRIC_RE = re.compile(
    r"(?i)\b(?:\d+(?:\.\d+)?\s*(?:ms|s|sec|seconds|mb|gb|%|req/s|rps|k)\b|"
    r"not|don't|do not|won't|never|avoid|instead|reject|must|agree|agreed|decided|constraint)\b"
)
_CONSTRAINT_CUE_RE = re.compile(
    r"(?i)\b(?:must|need(?:s)? to|require(?:s|d)?|limit|"
    r"under\s+\d+|less than|at least|agreed on|p99)\b"
)
_REJECT_CUE_RE = re.compile(
    r"(?i)\b(?:won't use|not using|reject(?:ed)?|drop(?:ped)?|ruled out|avoid)\b"
)
_QUESTION_CUE_RE = re.compile(r"\?\s*$|\b(?:open question|confirm whether|check with|tbd)\b", re.I)
_GUEST_SLUG_RE = re.compile(r"[^a-z0-9._-]+")


@dataclass(frozen=True)
class TranscriptTurn:
    """Single cleaned, timestamped utterance extracted from a call transcript."""

    timestamp: str
    speaker_raw: str
    speaker_id: str
    text: str


@dataclass
class ParsedTranscript:
    """Structured Tier-1 digest of a call transcript (raw transcript is discarded)."""

    turns: list[TranscriptTurn] = field(default_factory=list)
    speakers: dict[str, str] = field(default_factory=dict)
    speaker_summaries: dict[str, str] = field(default_factory=dict)
    candidate_constraints: list[str] = field(default_factory=list)
    candidate_rejected: list[str] = field(default_factory=list)
    candidate_questions: list[str] = field(default_factory=list)
    asr_warnings: list[str] = field(default_factory=list)
    redactions_applied: list[str] = field(default_factory=list)
    candidate_summary: str = ""
    candidate_rationale: str = ""


def _resolve_speaker_id(raw_speaker: str, speaker_map: dict[str, str]) -> str:
    clean_name = raw_speaker.strip()
    low = clean_name.lower()
    if low in speaker_map:
        return speaker_map[low]
    # Try stripping trailing parenthetical tags like "Alex Morgan (Guest)"
    base = re.sub(r"\s*\([^)]*\)\s*$", "", low).strip()
    if base in speaker_map:
        return speaker_map[base]
    slug = _GUEST_SLUG_RE.sub("-", low).strip("-")[:32] or "speaker"
    return f"guest:{slug}"


def _parse_raw_cues(raw_text: str) -> list[tuple[str, str, str]]:
    """Extract (timestamp, speaker_name, clean_text) tuples from VTT, SRT, or plain notes."""
    cues: list[tuple[str, str, str]] = []
    cur_ts = "00:00"
    last_speaker = "Speaker"

    lines = raw_text.splitlines()
    idx = 0
    while idx < len(lines):
        line = lines[idx].strip()
        idx += 1
        if not line or line == "WEBVTT" or line.isdigit():
            continue
        if line.startswith(("NOTE", "STYLE", "REGION")):
            continue

        ts_match = _VTT_TIMESTAMP_RE.match(line)
        if ts_match:
            hrs, mins, secs = ts_match.group(1), ts_match.group(2), ts_match.group(3)
            cur_ts = f"{int(hrs):02d}:{mins}:{secs}" if hrs else f"{mins}:{secs}"
            continue

        # Teams WebVTT cue: <v Speaker Name>text</v>
        voice_matches = list(_TEAMS_VOICE_RE.finditer(line))
        if voice_matches:
            for vm in voice_matches:
                spk = vm.group(1).strip()
                txt = _HTML_TAG_RE.sub("", vm.group(2)).strip()
                if txt:
                    last_speaker = spk
                    cues.append((cur_ts, spk, txt))
            continue

        cleaned_line = _HTML_TAG_RE.sub("", line).strip()
        if not cleaned_line:
            continue
        pref_match = _SPEAKER_PREFIX_RE.match(cleaned_line)
        if pref_match:
            spk, txt = pref_match.group(1).strip(), pref_match.group(2).strip()
            last_speaker = spk
            cues.append((cur_ts, spk, txt))
        else:
            cues.append((cur_ts, last_speaker, cleaned_line))
    return cues


def parse_meeting_transcript(
    raw_text: str,
    *,
    speaker_map: dict[str, str] | None = None,
    secret_policy: Literal["redact", "reject"] = "redact",
) -> ParsedTranscript:
    """Parse VTT/SRT/speaker text in Tier 1, chunk-scrub PII/secrets, and stage safe candidates."""
    resolved_map = {k.lower(): v for k, v in (speaker_map or {}).items()}
    raw_cues = _parse_raw_cues(raw_text)
    if not raw_cues:
        raise ValueError("Transcript contained no recognizable utterances")

    # Coalesce consecutive cues from the same speaker + same minute/turn, then chunk-scrub.
    coalesced: list[tuple[str, str, str]] = []
    for ts, spk, txt in raw_cues:
        if coalesced and coalesced[-1][1] == spk and len(coalesced[-1][2]) + len(txt) < 600:
            prev_ts, prev_spk, prev_txt = coalesced[-1]
            coalesced[-1] = (prev_ts, prev_spk, f"{prev_txt} {txt}")
        else:
            coalesced.append((ts, spk, txt))

    all_findings: list[str] = []
    scrubbed_turns: list[TranscriptTurn] = []

    # Batch utterances into <= 40,000-char chunks so full calls fit scrubber limits cleanly.
    batch: list[tuple[str, str, str]] = []
    batch_chars = 0

    def _flush_batch() -> None:
        nonlocal batch, batch_chars
        if not batch:
            return
        joined = "\n".join(f"[{idx}] {item[2]}" for idx, item in enumerate(batch))
        cleaned_joined, findings = sanitize_and_check_text(joined, policy=secret_policy)
        all_findings.extend(findings)
        cleaned_lines = cleaned_joined.splitlines()
        line_map: dict[int, str] = {}
        for cl in cleaned_lines:
            m = re.match(r"^\[(\d+)\]\s*(.*)$", cl)
            if m:
                line_map[int(m.group(1))] = m.group(2).strip()
        for idx, (ts, spk, orig_txt) in enumerate(batch):
            safe_txt = line_map.get(idx)
            if safe_txt is None:
                safe_txt, f2 = sanitize_and_check_text(orig_txt[:2000], policy=secret_policy)
                all_findings.extend(f2)
            spk_id = _resolve_speaker_id(spk, resolved_map)
            scrubbed_turns.append(
                TranscriptTurn(
                    timestamp=ts,
                    speaker_raw=spk,
                    speaker_id=spk_id,
                    text=safe_txt,
                )
            )
        batch = []
        batch_chars = 0

    for ts, spk, txt in coalesced:
        safe_piece = txt.replace("\r", " ").replace("\n", " ")[:4000]
        if batch and batch_chars + len(safe_piece) + 16 > _CHUNK_MAX_CHARS:
            _flush_batch()
        batch.append((ts, spk, safe_piece))
        batch_chars += len(safe_piece) + 16
    _flush_batch()

    result = ParsedTranscript(
        turns=scrubbed_turns,
        redactions_applied=list(dict.fromkeys(all_findings)),
    )

    per_speaker_bits: dict[str, list[str]] = {}
    for turn in scrubbed_turns:
        result.speakers[turn.speaker_id] = turn.speaker_raw
        per_speaker_bits.setdefault(turn.speaker_id, []).append(turn.text)
        txt = turn.text
        if _NEGATION_OR_METRIC_RE.search(txt) and len(result.asr_warnings) < 10:
            result.asr_warnings.append(
                f"[CHECK ASR @{turn.timestamp} {turn.speaker_id}] {txt[:180]}"[:ITEM_MAX]
            )
        if _CONSTRAINT_CUE_RE.search(txt) and len(result.candidate_constraints) < 12:
            result.candidate_constraints.append(
                f"[{turn.timestamp} {turn.speaker_id}] {txt[:180]}"[:ITEM_MAX]
            )
        if _REJECT_CUE_RE.search(txt) and len(result.candidate_rejected) < 8:
            result.candidate_rejected.append(
                f"[{turn.timestamp} {turn.speaker_id}] {txt[:180]}"[:ITEM_MAX]
            )
        if _QUESTION_CUE_RE.search(txt) and len(result.candidate_questions) < 8:
            result.candidate_questions.append(
                f"[{turn.timestamp} {turn.speaker_id}] {txt[:180]}"[:ITEM_MAX]
            )

    for spk_id, bits in per_speaker_bits.items():
        result.speaker_summaries[spk_id] = " | ".join(bits)[:450]

    speaker_list = ", ".join(sorted(result.speakers.keys()))
    if result.candidate_constraints:
        result.candidate_summary = (
            f"Call alignment ({speaker_list}): " + "; ".join(result.candidate_constraints[:2])
        )[:580]
    else:
        snippet = " / ".join(t.text[:140] for t in scrubbed_turns[-3:])
        result.candidate_summary = f"Call alignment ({speaker_list}): {snippet}"[:580]
    result.candidate_rationale = (
        f"Extracted from {len(scrubbed_turns)} scrubbed transcript turn(s) across {speaker_list}. "
        "Review numeric values and negations for ASR accuracy before Confirm Decision."
    )
    return result
