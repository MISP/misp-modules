#!/usr/bin/env python
import collections
import functools
import importlib
import json
import logging
import pathlib
import sys

from markdown.extensions.toc import slugify

import misp_modules

logging.captureWarnings(True)

GH_LINK = "https://github.com/MISP/misp-modules/tree/main/misp_modules/modules"
GH_DOC_LINK = "https://misp.github.io/misp-modules"

MODULE_TYPE_TITLE = {
    misp_modules.ModuleType.EXPANSION.value: "Expansion Modules",
    misp_modules.ModuleType.EXPORT_MOD.value: "Export Modules",
    misp_modules.ModuleType.IMPORT_MOD.value: "Import Modules",
    misp_modules.ModuleType.ACTION_MOD.value: "Action Modules",
    misp_modules.ModuleType.GATHERING.value: "Gathering Modules",
}
MODULE_INFO_TO_IGNORE = ["module-type", "author", "version"]

# ./
BASE = pathlib.Path(__file__).resolve().parent.parent
# ./documentation/
DOC_ROOT = pathlib.Path(__file__).resolve().parent
# ./misp_modules/
SRC_ROOT = pathlib.Path(misp_modules.__file__).resolve().parent


def _module_topics(module) -> list[str]:
    """Use the same classification for the catalog and GET /modules."""
    topics = module.introspection().get("topics")
    if not isinstance(topics, list) or not topics:
        raise ValueError(f"{module.__name__} must declare a non-empty list of topics")
    if any(not isinstance(t, str) or not t.strip() or t != t.strip() for t in topics):
        raise ValueError(f"Invalid topic in {module.__name__}: {topics!r}")
    if len({slugify(t, "-") for t in topics}) != len(topics):
        raise ValueError(f"Duplicate topic in {module.__name__}: {topics!r}")
    return sorted(topics, key=str.casefold)


def _topic_link(topic: str, prefix: str = "") -> str:
    return f"[{topic}]({prefix}topics.md#{slugify(topic, '-')})"


@functools.cache
def _get_all_module_info() -> dict:
    misp_modules.promote_lib_to_root()
    result = collections.defaultdict(dict)
    modules = misp_modules.iterate_modules(SRC_ROOT / misp_modules.MODULES_DIR)
    for folder, path in sorted(modules, key=lambda pair: pair[1].stem):
        package = f"{misp_modules.__package__}.{misp_modules.MODULES_DIR}.{folder.name}.{path.stem}"
        try:
            module = importlib.import_module(package)
            info = {**module.version(), "topics": _module_topics(module)}
        except ImportError as exc:
            raise ImportError(f"Cannot document {package}: {exc}") from exc
        result[folder.name][path.stem] = info
    return result


def _guide(module_type: str, key: str) -> pathlib.Path | None:
    # Some guides predate the directory/identifier naming convention.
    if (module_type, key) == ("import_mod", "cuckooimport"):
        return DOC_ROOT / "cuckooimport.md"
    if (module_type, key) == ("gathering", "beaconbeagle_gathering"):
        return DOC_ROOT / "gathering/beaconbeagle.md"
    if module_type == "expansion" and key.startswith("domaintools_iris_"):
        return DOC_ROOT / "mkdocs/domaintools.md"
    for ext in ("md", "json"):
        guide = DOC_ROOT / module_type / f"{key}.{ext}"
        if guide.is_file():
            return guide
    return None


def _generate_doc(module_type: str, *, mkdocs: bool = False) -> list[str]:
    markdown = []
    logo_path = "../logos" if mkdocs else "logos"
    if module_type == "gathering":
        guide = "gathering-guide.md" if mkdocs else "mkdocs/gathering-guide.md"
        markdown.append(f"\nSee the [gathering guide]({guide}) for the feed contract and how to add a source.\n")
    gh_path = f"{GH_LINK}/{module_type}"
    for module_name, module_info in _get_all_module_info()[module_type].items():
        gh_ref = f"{gh_path}/{module_name}.py"
        module_info = module_info.copy()
        for i in MODULE_INFO_TO_IGNORE:
            module_info.pop(i)
        try:
            module_name_pretty = module_info.pop("name")
        except KeyError:
            exit(f"ERROR: Issue with module {module_name} - no field 'name' provided")
        if module_name_pretty == "":
            module_name_pretty = module_name
        markdown.append(f"\n#### [{module_name_pretty}]({gh_ref})\n")
        topics = ", ".join(_topic_link(t, "" if mkdocs else "mkdocs/") for t in module_info.pop("topics"))
        markdown.append(f"\n**Topics** {topics} · **Module** `{module_name}`\n")
        if logo := module_info.pop("logo", None):
            markdown.append(f"\n<img src={logo_path}/{logo} height=60>\n")
        if "description" in module_info:
            markdown.append(f"\n{module_info.pop('description')}\n")
        links = f"[[source code]({gh_ref})]"
        if guide := _guide(module_type, module_name):
            target = guide.relative_to(DOC_ROOT)
            if mkdocs:
                target = f"https://github.com/MISP/misp-modules/blob/main/documentation/{target}"
            links += f" · [Guide]({target})"
        markdown.append(links + "\n")
        if "features" in module_info:
            markdown.append(_get_single_value("features", str(module_info.pop("features")).replace("\n", "\n>")))
        for field, value in sorted(module_info.items()):
            if not value:
                continue
            if isinstance(value, list):
                markdown.append(_handle_list(field, value))
                continue
            markdown.append(_get_single_value(field, str(value).replace("\n", "\n>")))
        markdown.append("\n-----\n")
    return [line.rstrip() + "\n" for line in "".join(markdown).splitlines()]


def _module_link(module_type, name, *, mkdocs=True):
    path = f"{module_type}.md" if mkdocs else f"{GH_DOC_LINK}/{module_type}/"
    return f"[{name}]({path}#{slugify(name, '-')})"


def write_topic_index():
    groups = collections.defaultdict(list)
    for module_type, title in MODULE_TYPE_TITLE.items():
        for key, info in _get_all_module_info()[module_type].items():
            name = info["name"] or key
            link = _module_link(module_type, name)
            row = f"* {link} · {title.removesuffix(' Modules')} · `{key}`\n"
            for topic in info["topics"]:
                groups[topic].append((name.casefold(), row, f"{module_type}/{key}"))

    topics = sorted(groups, key=str.casefold)
    anchors = [slugify(t, "-") for t in topics]
    if not all(anchors) or len(set(anchors)) != len(anchors):
        raise ValueError("Topic headings must have unique, non-empty anchors")
    registry = {topic: sorted(key for _, _, key in groups[topic]) for topic in topics}
    (DOC_ROOT / "topics.json").write_text(json.dumps(registry, indent=2) + "\n")

    markdown = [
        "# Modules by topic\n\n",
        (
            "Choose a topic or search this page for a module name or identifier. "
            "Modules appear under every relevant topic. Each entry shows the module type and identifier.\n\n"
            "For the same topics in the API, read `mispattributes.topics` from `GET /modules`.\n\n"
        ),
    ]
    for topic in topics:
        markdown.append(f"* {_topic_link(topic)} ({len(groups[topic])})\n")
    for topic in topics:
        markdown.append(f"\n## {topic}\n\n")
        markdown.extend(row for _, row, _ in sorted(groups[topic]))
    (DOC_ROOT / "mkdocs/topics.md").write_text("".join(markdown))


def _generate_index_doc(module_type: str, *, mkdocs: bool) -> list[str]:
    markdown = []
    for key, info in _get_all_module_info()[module_type].items():
        link = _module_link(module_type, info["name"] or key, mkdocs=mkdocs)
        topics = ", ".join(_topic_link(t, "" if mkdocs else "documentation/mkdocs/") for t in info["topics"])
        description = " ".join(info["description"].splitlines())
        row = f"* {link} · {topics} — {description}"
        if not mkdocs and (guide := _guide(module_type, key)):
            row += f" [Guide]({guide.relative_to(BASE)})"
        markdown.append(row.rstrip() + "\n")
    return markdown


def _get_single_value(field: str, value: str) -> str:
    return f"\n- **{field}**:\n>{value}\n"


def _handle_list(field: str, values: list[str]) -> str:
    if len(values) == 1:
        return _get_single_value(field, values[0])
    values = "\n> - ".join(values)
    return f"\n- **{field}**:\n> - {values}\n"


def write_doc_for_readme():
    markdown = ["# MISP modules documentation\n\n[Browse by topic](mkdocs/topics.md)\n"]
    for path, title in MODULE_TYPE_TITLE.items():
        markdown.append(f"\n## {title}\n")
        markdown.extend(_generate_doc(path))
    (DOC_ROOT / "README.md").write_text("".join(markdown))


def write_docs_for_mkdocs():
    for path, title in MODULE_TYPE_TITLE.items():
        markdown = [f"# {title}\n\n[Browse by topic](topics.md)\n", *_generate_doc(path, mkdocs=True)]
        (DOC_ROOT / "mkdocs" / f"{path}.md").write_text("".join(markdown))


def update_index(path: pathlib.Path, *, mkdocs: bool):
    """Replace only the module list, keeping the surrounding hand-written sections."""
    before, heading, rest = path.read_text().partition("## Existing MISP modules\n")
    if not heading:
        raise ValueError(f"Missing module list heading in {path}")
    _, separator, after = rest.partition("\n## ")
    topics = "topics.md" if mkdocs else "documentation/mkdocs/topics.md"
    markdown = [before, heading, f"\n[Browse all modules by topic]({topics})\n"]
    for module_type, title in MODULE_TYPE_TITLE.items():
        markdown.append(f"\n### {title}\n\n")
        markdown.extend(_generate_index_doc(module_type, mkdocs=mkdocs))
    path.write_text("".join(markdown) + separator + after)


def main():
    """Generate documentation."""
    write_doc_for_readme()
    write_docs_for_mkdocs()
    write_topic_index()
    update_index(DOC_ROOT / "mkdocs/index.md", mkdocs=True)
    update_index(BASE / "README.md", mkdocs=False)
    return 0


if __name__ == "__main__":
    sys.exit(main())
