import base64
import json
import shutil
import subprocess
from pathlib import Path
from unittest.mock import patch

import pytest

from misp_modules.modules.expansion import convert_markdown_to_pdf as converter


def test_sanitize_nested_raw_content():
    raw_block = {"t": "RawBlock", "c": ["html", "<div>note</div>"]}
    raw_inline = {"t": "RawInline", "c": ["html", "<b>"]}
    code = {"t": "CodeBlock", "c": [["", ["mermaid"], []], "graph TD"]}
    doc = {
        "meta": {"title": {"t": "MetaInlines", "c": [raw_inline]}},
        "blocks": [
            raw_block,
            {"t": "BlockQuote", "c": [{"t": "BulletList", "c": [[raw_block]]}]},
            {"t": "Para", "c": [{"t": "Strong", "c": [raw_inline]}]},
            code,
        ],
    }

    result = converter.sanitize_ast(doc)
    literal_block = {"t": "CodeBlock", "c": [["", [], []], "<div>note</div>"]}
    literal_inline = {"t": "Code", "c": [["", [], []], "<b>"]}
    assert result["meta"]["title"]["c"] == [literal_inline]
    assert result["blocks"] == [
        literal_block,
        {"t": "BlockQuote", "c": [{"t": "BulletList", "c": [[literal_block]]}]},
        {"t": "Para", "c": [{"t": "Strong", "c": [literal_inline]}]},
        code,
    ]


def test_misp_references_keep_text_without_styles_or_image_data():
    paragraph = {
        "t": "Para",
        "c": [
            {"t": "RawInline", "c": ["html", '<span style="color: #333;">']},
            {"t": "Str", "c": "attribute"},
            {"t": "RawInline", "c": ["html", "</span>"]},
            {"t": "RawInline", "c": ["html", '<img src="data:image/png;base64,AAAA"/>']},
        ],
    }
    result = converter.sanitize_ast(paragraph)
    assert result["c"][:3] == [{"t": "Str", "c": value} for value in ("", "attribute", "")]
    assert result["c"][3] == {"t": "Code", "c": [["", [], []], "[image]"]}


@pytest.mark.skipif(not shutil.which("pandoc"), reason="requires the Pandoc executable")
def test_convert_sends_sanitized_document_to_renderer():
    markdown = """---
title: 'A <b>report</b>'
header-includes: '<div>header</div>'
css: custom.css
---

**Report**

> <div>nested</div>

| Column |
| ------ |
| before <b>cell</b> after |
"""
    documents = []

    def render(command, check):
        source = Path(command[-1])
        documents.append(source.read_text(encoding="utf-8"))
        (source.parent / "output").write_bytes(b"pdf")

    with patch.object(converter.subprocess, "run", side_effect=render) as renderer:
        assert base64.b64decode(converter.convert(markdown)) == b"pdf"

    command = renderer.call_args.args[0]
    assert "--pdf-engine-opt=--no-images" in command
    assert "--pdf-engine-opt=--disable-javascript" in command
    assert "--pdf-engine-opt=--disable-local-file-access" in command
    (document,) = documents
    assert set(json.loads(document)["meta"]) == {"title"}
    html = subprocess.run(
        ["pandoc", "-f", "json", "-t", "html", "--standalone"],
        input=document,
        check=True,
        capture_output=True,
        text=True,
    ).stdout
    assert "<strong>Report</strong>" in html
    assert "&lt;div&gt;nested&lt;/div&gt;" in html
    assert "&lt;b&gt;" in html
    assert "<b>" not in html
    assert "custom.css" not in html
