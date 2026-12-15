# SPDX-FileCopyrightText: Copyright (C) 2026
# SPDX-License-Identifier: MPL-2.0
"""Standalone HTML/Markdown rendering for stored Sentinel analyses."""

from __future__ import annotations

import html
from datetime import UTC, datetime
from typing import Any

SECTION_LABELS = (
    ("summary", "摘要"),
    ("evidence", "證據"),
    ("assessment", "研判"),
    ("recommendation", "建議"),
)

CATEGORY_LABELS = {
    "volume": "大量資料洪水",
    "recon": "端口掃描／偵察",
    "rate": "高頻連線",
    "web": "惡意 HTTP",
    "auth": "SSH 嘗試",
}

_REPORT_CSS = """
:root {
  --ink: #17212b;
  --muted: #5d6b7a;
  --line: #dbe3eb;
  --panel: #f7f9fb;
  --accent: #0b7285;
  --low: #2b8a3e;
  --medium: #b26a00;
  --high: #c92a2a;
}
* { box-sizing: border-box; }
body {
  margin: 0;
  padding: 28px;
  background: #edf2f6;
  color: var(--ink);
  font-family: "Noto Sans TC", "Microsoft JhengHei", "Segoe UI", sans-serif;
  font-size: 14px;
  line-height: 1.65;
}
.page {
  max-width: 960px;
  margin: 0 auto;
  padding: 32px 36px 36px;
  background: #fff;
  border: 1px solid var(--line);
  border-radius: 14px;
  box-shadow: 0 14px 42px rgba(18, 35, 51, .09);
}
header { padding-bottom: 18px; border-bottom: 2px solid var(--ink); }
.kicker {
  color: var(--accent);
  font-family: Consolas, "SFMono-Regular", monospace;
  font-size: 11px;
  letter-spacing: .12em;
}
h1 { margin: 8px 0 4px; font-size: 28px; letter-spacing: -.02em; }
h1 .id { color: var(--muted); font-size: 18px; font-weight: 500; }
h2 { margin: 26px 0 10px; font-size: 18px; }
h3 { margin: 18px 0 8px; font-size: 14px; }
.headline { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; }
.headline strong { font-family: Consolas, monospace; font-size: 19px; }
.sep { color: var(--muted); }
.pill {
  display: inline-block;
  padding: 3px 9px;
  border-radius: 999px;
  color: #fff;
  font-family: Consolas, monospace;
  font-size: 11px;
  letter-spacing: .05em;
}
.pill.low { background: var(--low); }
.pill.medium { background: var(--medium); }
.pill.high { background: var(--high); }
.meta { margin-top: 8px; color: var(--muted); font-size: 12px; }
.score-grid {
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
  gap: 10px;
  margin: 20px 0 4px;
}
.score-card { padding: 11px 12px; border: 1px solid var(--line); border-radius: 9px; background: var(--panel); }
.score-card span { display: block; color: var(--muted); font-size: 11px; }
.score-card strong { display: block; margin-top: 3px; font-family: Consolas, monospace; font-size: 18px; }
section { margin-top: 8px; }
ul { margin: 6px 0 0; padding-left: 20px; }
li { margin: 3px 0; }
.reasons li { color: #334e68; }
.analysis p { margin: 5px 0 12px; white-space: pre-wrap; overflow-wrap: anywhere; }
.analysis .ai-section { padding-left: 12px; border-left: 3px solid var(--line); }
.analysis .ai-section h3 { margin-top: 14px; color: var(--accent); }
.note { color: var(--muted); font-size: 12px; }
table { width: 100%; border-collapse: collapse; margin-top: 8px; font-size: 12px; }
th, td { padding: 7px 8px; border-bottom: 1px solid var(--line); text-align: left; vertical-align: top; overflow-wrap: anywhere; }
th { background: var(--panel); color: #31485e; font-weight: 600; white-space: nowrap; }
td time { white-space: nowrap; }
.badge {
  display: inline-block;
  margin: 0 4px 2px 0;
  padding: 1px 5px;
  border: 1px solid #bfd0df;
  border-radius: 4px;
  color: #36566f;
  font-family: Consolas, monospace;
  font-size: 10px;
  white-space: nowrap;
}
code { font-family: Consolas, "SFMono-Regular", monospace; font-size: .95em; }
.kv { width: 100%; border-collapse: collapse; margin-top: 8px; }
.kv th { width: 170px; }
.kv th, .kv td { border-bottom: 1px solid var(--line); }
.footer { margin-top: 30px; padding-top: 14px; border-top: 1px solid var(--line); color: var(--muted); font-size: 11px; }
@media print {
  body { padding: 0; background: #fff; }
  .page { max-width: none; padding: 0; border: 0; box-shadow: none; }
  section { break-inside: avoid; }
  table { font-size: 10px; }
}
@media (max-width: 700px) {
  body { padding: 10px; }
  .page { padding: 18px 16px; }
  .score-grid { grid-template-columns: repeat(2, minmax(0, 1fr)); }
}
"""


def _esc(value: Any, default: str = "—") -> str:
    if value is None or value == "":
        return default
    return html.escape(str(value), quote=True)


def _md(value: Any, default: str = "—") -> str:
    if value is None or value == "":
        return default
    text = " ".join(str(value).split())
    text = text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    text = text.replace("|", "\\|").replace("`", "'")
    return text


def _format_time(value: Any) -> str:
    if value is None or value == "":
        return "—"
    text = str(value)
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=UTC)
        parsed = parsed.astimezone(UTC)
        return parsed.strftime("%Y-%m-%d %H:%M:%S UTC")
    except (TypeError, ValueError):
        return text


def _format_ts(value: Any) -> str:
    try:
        parsed = datetime.fromtimestamp(float(value), UTC)
        return parsed.strftime("%Y-%m-%d %H:%M:%S UTC")
    except (TypeError, ValueError, OSError):
        return "—"


def _format_duration(value: Any) -> str:
    try:
        seconds = max(0.0, float(value) / 1000.0)
    except (TypeError, ValueError):
        return "—"
    return f"{seconds:.1f} 秒"


def _format_bytes(value: Any) -> str:
    try:
        amount = int(value)
    except (TypeError, ValueError):
        return "—"
    if amount >= 1024 * 1024:
        return f"{amount / 1048576:.1f} MB"
    if amount >= 1024:
        return f"{amount / 1024:.1f} KB"
    return f"{amount} B"


def _count_text(items: Any, key: str) -> str:
    parts: list[str] = []
    if isinstance(items, list):
        for item in items:
            if not isinstance(item, dict):
                continue
            value = item.get(key)
            if value is None or value == "":
                continue
            count = item.get("count")
            parts.append(f"{value} × {count}" if count is not None else str(value))
    return "、".join(parts) or "—"


def _categories_text(categories: Any) -> str:
    if not isinstance(categories, list) or not categories:
        return "無"
    return "、".join(
        f"{CATEGORY_LABELS.get(str(item), str(item))}（{item}）" for item in categories
    )


def _event_time(event: dict[str, Any]) -> str:
    iso = event.get("iso_time")
    if iso:
        return _format_time(iso)
    return _format_ts(event.get("ts"))


def _event_parts(event: dict[str, Any]) -> tuple[list[str], str, str]:
    flags: list[str] = []
    if event.get("http_request"):
        flags.append("HTTP")
    if event.get("ssh_attempt"):
        flags.append("SSH")
    if event.get("telnet_attempt"):
        flags.append("TELNET")
    if event.get("flood"):
        flags.append("FLOOD")
    path = str(event.get("path") or "")
    detail = str(event.get("detail") or "")
    return flags, path, detail


def _stats_rows(stats: dict[str, Any]) -> list[tuple[str, str]]:
    return [
        ("分析窗口", f"{_esc(stats.get('window_sec'), '—')} 秒"),
        ("事件總數", _esc(stats.get("event_count"), "0")),
        ("HTTP 請求證據", _esc(stats.get("http_requests"), "0")),
        ("SSH 嘗試證據", _esc(stats.get("ssh_attempts"), "0")),
        ("惡意 HTTP 路徑事件", _esc(stats.get("malicious_http_events"), "0")),
        ("payload 合計", _esc(_format_bytes(stats.get("payload_bytes")), "0 B")),
    ]


def _level_class(value: Any) -> str:
    level = str(value or "low").lower()
    return level if level in ("low", "medium", "high") else "low"


def _analysis_sections(analysis: dict[str, Any]) -> list[tuple[str, str]]:
    sections = analysis.get("sections")
    if not isinstance(sections, dict):
        sections = {}
    rendered: list[tuple[str, str]] = []
    for key, label in SECTION_LABELS:
        value = sections.get(key)
        if value not in (None, ""):
            rendered.append((label, str(value)))
    return rendered


def render_analysis_html(analysis: dict[str, Any], version: str = "") -> str:
    stats = analysis.get("stats") if isinstance(analysis.get("stats"), dict) else {}
    level = str(analysis.get("level") or stats.get("rule_level") or "low").upper()
    level_cls = _level_class(analysis.get("level") or stats.get("rule_level"))
    score = analysis.get("score", stats.get("rule_score", 0))
    base_score = analysis.get("base_score", stats.get("base_score", 0))
    bonus = analysis.get("bonus", stats.get("bonus", 0))
    analysis_id = analysis.get("id", "—")
    mode = "自動分析" if analysis.get("auto") else "手動分析"
    source = analysis.get("source") or "—"
    event_count = analysis.get("event_count", stats.get("event_count", 0)) or 0
    events = analysis.get("events")
    if not isinstance(events, list):
        events = []

    reasons_html = ""
    reasons = stats.get("rule_reasons") or []
    if isinstance(reasons, list) and reasons:
        reasons_html = "<ul class=\"reasons\">" + "".join(f"<li>{_esc(item)}</li>" for item in reasons) + "</ul>"
    else:
        reasons_html = "<p class=\"note\">沒有規則原因。</p>"

    sections = _analysis_sections(analysis)
    if sections:
        analysis_html = "".join(
            f'<div class="ai-section"><h3>{_esc(label)}</h3><p>{_esc(text)}</p></div>'
            for label, text in sections
        )
    else:
        analysis_html = f'<p>{_esc(analysis.get("text"), "沒有分析內容。")}</p>'

    stat_rows_html = "".join(
        f"<tr><th>{_esc(label)}</th><td>{_esc(value)}</td></tr>"
        for label, value in _stats_rows(stats)
    )
    detail_rows = [
        ("事件類型", _count_text(stats.get("event_types"), "event")),
        ("端口", _count_text(stats.get("ports"), "port")),
        ("服務", _count_text(stats.get("services"), "service")),
        ("HTTP 路徑", _count_text(stats.get("http_paths"), "path")),
        ("來源", _count_text(stats.get("sources"), "source")),
    ]
    detail_rows_html = "".join(
        f"<tr><th>{_esc(label)}</th><td>{_esc(value)}</td></tr>"
        for label, value in detail_rows
    )

    event_rows_html = ""
    for event in events:
        if not isinstance(event, dict):
            continue
        flags, path, detail = _event_parts(event)
        flag_html = "".join(f'<span class="badge">{_esc(flag)}</span>' for flag in flags)
        evidence_html = f"{flag_html}{_esc(path) if path else ''}"
        if path and detail:
            evidence_html += "<br>"
        if detail:
            evidence_html += _esc(detail)
        if not evidence_html:
            evidence_html = "—"
        event_rows_html += (
            "<tr>"
            f"<td><time>{_esc(_event_time(event))}</time></td>"
            f"<td>{_esc(event.get('source'))}</td>"
            f"<td>{_esc(event.get('service'))}</td>"
            f"<td>{_esc(event.get('event'))}</td>"
            f"<td>{_esc(event.get('port'))}</td>"
            f"<td>{evidence_html}</td>"
            "</tr>"
        )
    if not event_rows_html:
        event_rows_html = '<tr><td colspan="6">此分析沒有事件快照。</td></tr>'

    snapshot_note = f"顯示 {len(events)} 筆事件快照"
    if event_count and len(events) < int(event_count):
        snapshot_note += f"（分析當下共 {event_count} 筆事件）"
    snapshot_note += "；所有時間為 UTC。"

    version_text = f" · App 版本 {_esc(version)}" if version else ""
    meta = (
        f"分析時間：{_esc(_format_time(analysis.get('created_at') or _format_ts(analysis.get('ts'))))}"
        f" · {mode} · 耗時 {_esc(_format_duration(analysis.get('duration_ms')))}"
        f" · 主要來源：{_esc(source)}{version_text}"
    )
    categories = _categories_text(stats.get("categories"))
    header = (
        '<!doctype html><html lang="zh-Hant"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width, initial-scale=1">'
        f"<title>UNO Q Sentinel 事件報告 #{_esc(analysis_id)}</title>"
        f"<style>{_REPORT_CSS}</style></head><body><main class=\"page\">"
        "<header>"
        '<div class="kicker">UNO Q SENTINEL · INCIDENT REPORT</div>'
        f'<h1>事件報告 <span class="id">#{_esc(analysis_id)}</span></h1>'
        f'<div class="headline"><span class="pill {level_cls}">{_esc(level)}</span>'
        f"<strong>{_esc(score)} / 100</strong>"
        f'<span class="sep">·</span><span>{mode}</span>'
        '<span class="sep">·</span><span>事件 ' + _esc(event_count) + "</span></div>"
        f'<div class="meta">{meta}</div>'
        "</header>"
        '<div class="score-grid">'
        f'<div class="score-card"><span>最高規則</span><strong>{_esc(base_score)}</strong></div>'
        f'<div class="score-card"><span>多訊號加成</span><strong>+{_esc(bonus)}</strong></div>'
        f'<div class="score-card"><span>事件數</span><strong>{_esc(event_count)}</strong></div>'
        f'<div class="score-card"><span>端口數</span><strong>{_esc(stats.get("unique_ports"), "0")}</strong></div>'
        "</div>"
        "<section>"
        "<h2>規則觸發原因</h2>"
        f"{reasons_html}"
        f'<p class="note">觸發類別：{_esc(categories)}</p>'
        "</section>"
        '<section class="analysis">'
        "<h2>AI 分析</h2>"
        f"{analysis_html}"
        '<p class="note">AI 分析師只提供解讀與建議，不參與規則分數或等級判定。</p>'
        "</section>"
        "<section>"
        "<h2>事件統計</h2>"
        f'<table class="kv">{stat_rows_html}{detail_rows_html}</table>'
        "</section>"
        "<section>"
        "<h2>事件時間線</h2>"
        f'<p class="note">{_esc(snapshot_note)}</p>'
        "<table><thead><tr><th>時間</th><th>來源</th><th>服務</th><th>事件</th><th>端口</th><th>證據／詳情</th></tr></thead>"
        f"<tbody>{event_rows_html}</tbody></table>"
        "</section>"
        '<div class="footer">'
        "本報告由 UNO Q Sentinel 產生。事件欄位可能來自攻擊者，已以純文字呈現；"
        "AI 內容僅供分析與演練參考，不會自動執行封鎖或處置。"
        "</div>"
        "</main></body></html>"
    )
    return header


def render_analysis_markdown(analysis: dict[str, Any], version: str = "") -> str:
    stats = analysis.get("stats") if isinstance(analysis.get("stats"), dict) else {}
    level = str(analysis.get("level") or stats.get("rule_level") or "low").upper()
    score = analysis.get("score", stats.get("rule_score", 0))
    base_score = analysis.get("base_score", stats.get("base_score", 0))
    bonus = analysis.get("bonus", stats.get("bonus", 0))
    analysis_id = analysis.get("id", "—")
    mode = "自動分析" if analysis.get("auto") else "手動分析"
    source = analysis.get("source") or "—"
    event_count = analysis.get("event_count", stats.get("event_count", 0)) or 0
    events = analysis.get("events")
    if not isinstance(events, list):
        events = []

    lines: list[str] = [
        f"# UNO Q Sentinel 事件報告 #{analysis_id}",
        "",
        f"- 風險等級：**{level}**（{score}/100）",
        f"- 最高規則分數：{base_score}；多訊號加成：+{bonus}",
        f"- 分析時間：{_format_time(analysis.get('created_at') or _format_ts(analysis.get('ts')))}",
        f"- 分析模式：{mode}；耗時：{_format_duration(analysis.get('duration_ms'))}",
        f"- 主要來源：{_md(source)}；事件數：{event_count}",
        f"- 觸發類別：{_md(_categories_text(stats.get('categories')))}",
    ]
    if version:
        lines.append(f"- App 版本：{_md(version)}")
    lines += ["", "## 規則觸發原因", ""]
    reasons = stats.get("rule_reasons") or []
    if isinstance(reasons, list) and reasons:
        lines += [f"- {_md(item)}" for item in reasons]
    else:
        lines.append("- 沒有規則原因。")
    lines += ["", "## AI 分析", ""]
    sections = _analysis_sections(analysis)
    if sections:
        for label, text in sections:
            lines += [f"### {_md(label)}", "", _md(text), ""]
    else:
        lines += [_md(analysis.get("text"), "沒有分析內容。"), ""]
    lines += [
        "> AI 分析師只提供解讀與建議，不參與規則分數或等級判定。",
        "",
        "## 事件統計",
        "",
    ]
    for label, value in _stats_rows(stats):
        lines.append(f"- {_md(label)}：{_md(value)}")
    for label, value in (
        ("事件類型", _count_text(stats.get("event_types"), "event")),
        ("端口", _count_text(stats.get("ports"), "port")),
        ("服務", _count_text(stats.get("services"), "service")),
        ("HTTP 路徑", _count_text(stats.get("http_paths"), "path")),
        ("來源", _count_text(stats.get("sources"), "source")),
    ):
        lines.append(f"- {_md(label)}：{_md(value)}")
    lines += ["", "## 事件時間線", ""]
    snapshot_note = f"顯示 {len(events)} 筆事件快照"
    if event_count and len(events) < int(event_count):
        snapshot_note += f"（分析當下共 {event_count} 筆事件）"
    snapshot_note += "；所有時間為 UTC。"
    lines += [f"> {snapshot_note}", ""]
    if events:
        lines += [
            "| 時間 | 來源 | 服務 | 事件 | 端口 | 證據／詳情 |",
            "|---|---|---|---|---|---|",
        ]
        for event in events:
            if not isinstance(event, dict):
                continue
            flags, path, detail = _event_parts(event)
            evidence_parts = list(flags)
            if path:
                evidence_parts.append(f"path={path}")
            if detail:
                evidence_parts.append(detail)
            evidence = "; ".join(evidence_parts) or "—"
            lines.append(
                "| "
                + " | ".join(
                    [
                        _md(_event_time(event)),
                        _md(event.get("source")),
                        _md(event.get("service")),
                        _md(event.get("event")),
                        _md(event.get("port")),
                        _md(evidence),
                    ]
                )
                + " |"
            )
    else:
        lines.append("此分析沒有事件快照。")
    lines += [
        "",
        "---",
        "",
        "本報告由 UNO Q Sentinel 產生。事件欄位可能來自攻擊者，已以純文字呈現；"
        "AI 內容僅供分析與演練參考，不會自動執行封鎖或處置。",
    ]
    return "\n".join(lines) + "\n"
