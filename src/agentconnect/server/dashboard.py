"""Self-contained Web Control Dashboard loader for AgentConnect Team Hubs."""

from __future__ import annotations

from pathlib import Path

DASHBOARD_HTML = Path(__file__).with_name("dashboard.html").read_text(encoding="utf-8")
DASHBOARD_JS = Path(__file__).with_name("dashboard.js").read_text(encoding="utf-8")
