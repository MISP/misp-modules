"""Check the committed catalog without importing optional module dependencies."""

import json
import re
from collections import defaultdict
from pathlib import Path

import misp_modules

ROOT = Path(__file__).resolve().parents[1]
DOCS = ROOT / "documentation"
TOPICS = json.loads((DOCS / "topics.json").read_text())
MODULES = defaultdict(list)
for topic, keys in TOPICS.items():
    for key in keys:
        MODULES[key].append(topic)


def test_every_module_has_topics():
    discovered = {
        f"{folder.name}/{path.stem}" for folder, path in misp_modules.iterate_modules(ROOT / "misp_modules" / "modules")
    }
    assert set(MODULES) == discovered
    for topic, keys in TOPICS.items():
        assert topic.strip() and keys
        assert keys == sorted(set(keys)), topic


def test_topic_index():
    catalog = (DOCS / "mkdocs/topics.md").read_text()
    sections = catalog.split("\n## ")[1:]
    assert [section.split("\n", 1)[0] for section in sections] == list(TOPICS)
    for section in sections:
        topic, rows = section.split("\n", 1)
        links = re.findall(r"^\* .*?\]\((\w+)\.md#[^)]+\).*?`([^`]+)`$", rows, re.MULTILINE)
        assert sorted(f"{directory}/{name}" for directory, name in links) == TOPICS[topic]


def topic_labels(text):
    return re.findall(r"\[([^\]]+)\]\((?:\.\./mkdocs/)?topics\.md#[^)]+\)", text)


def test_reference_topics():
    for module_type in misp_modules.ModuleType:
        page = (DOCS / "mkdocs" / f"{module_type.value}.md").read_text()
        entries = re.findall(r"^\*\*Topics\*\* (.+) · \*\*Module\*\* `([^`]+)`$", page, re.MULTILINE)
        expected = [(key, topics) for key, topics in MODULES.items() if key.startswith(f"{module_type.value}/")]
        actual = [(f"{module_type.value}/{name}", topic_labels(links)) for links, name in entries]
        assert sorted(actual) == sorted(expected)


def test_guide_topics():
    for key, topics in MODULES.items():
        guide = DOCS / f"{key}.md"
        if guide.exists():
            labels = re.findall(r"^\*\*Topics\*\* (.+)$", guide.read_text(), re.MULTILINE)
            assert len(labels) == 1 and topic_labels(labels[0]) == topics, key
        metadata = DOCS / f"{key}.json"
        if metadata.exists():
            assert json.loads(metadata.read_text())["topics"] == topics, key
