"""The brand tokens have one source (web/src/tokens.css); docs/brand/tokens.json mirrors it."""

import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def test_tokens_json_matches_tokens_css() -> None:
    css = (ROOT / "web" / "src" / "tokens.css").read_text(encoding="utf-8")
    tokens = dict(re.findall(r"--([\w-]+):\s*([^;]+);", css))
    assert tokens["red"] == "#e5202e"
    assert (
        json.loads((ROOT / "docs" / "brand" / "tokens.json").read_text(encoding="utf-8")) == tokens
    )


def test_app_styles_use_tokens_only() -> None:
    styles = (ROOT / "web" / "src" / "styles.css").read_text(encoding="utf-8")
    assert not re.findall(r"#[0-9a-fA-F]{3,8}\b|rgba?\(", styles)
