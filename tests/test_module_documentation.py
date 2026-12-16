"""Check the committed catalog without importing optional module dependencies."""

import json
import re
from collections import Counter
from pathlib import Path

import misp_modules

ROOT = Path(__file__).resolve().parents[1]
DOCS = ROOT / "documentation"
TOPICS = json.loads((DOCS / "topics.json").read_text())
MODULES = {key: topic for topic, keys in TOPICS.items() for key in keys}


def test_one_topic_per_module():
    discovered = [
        f"{folder.name}/{path.stem}" for folder, path in misp_modules.iterate_modules(ROOT / "misp_modules" / "modules")
    ]
    assert Counter(key for keys in TOPICS.values() for key in keys) == Counter(discovered)


def test_topic_index():
    catalog = (DOCS / "mkdocs/topics.md").read_text()
    sections = catalog.split("\n## ")[1:]
    assert len(sections) == len(TOPICS)
    for section in sections:
        topic, rows = section.split("\n", 1)
        links = re.findall(r"^\* .*?\]\((\w+)\.md#[^)]+\).*?`([^`]+)`$", rows, re.MULTILINE)
        assert sorted(f"{directory}/{name}" for directory, name in links) == sorted(TOPICS[topic])


def test_reference_and_guide_topics():
    for module_type in misp_modules.ModuleType:
        page = (DOCS / "mkdocs" / f"{module_type.value}.md").read_text()
        entries = re.findall(r"^\*\*Topic\*\* \[([^\]]+)\].*?\*\*Module\*\* `([^`]+)`$", page, re.MULTILINE)
        expected = [(topic, key) for key, topic in MODULES.items() if key.startswith(f"{module_type.value}/")]
        assert sorted((topic, f"{module_type.value}/{name}") for topic, name in entries) == sorted(expected)

    for key, topic in MODULES.items():
        guide = DOCS / f"{key}.md"
        if guide.exists():
            assert f"**Topic** [{topic}](../mkdocs/topics.md#" in guide.read_text(), key
        metadata = DOCS / f"{key}.json"
        if metadata.exists():
            assert json.loads(metadata.read_text())["topic"] == topic, key
