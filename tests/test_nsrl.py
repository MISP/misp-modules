import json
import sqlite3
from contextlib import closing

import pytest

from misp_modules.modules.expansion import nsrl

UUID = "5b582d80-7a7e-4b6a-9f22-77656e72bb3b"
HASH = "A" * 64


def query(kind, value, **config):
    return json.dumps({"attribute": {"type": kind, "value": value, "uuid": UUID}, "config": config})


@pytest.fixture(params=["table", "view"])
def catalog(tmp_path, monkeypatch, request):
    path = tmp_path / "rds release 3.sqlite"
    with closing(sqlite3.connect(path)) as db:
        table = "file" if request.param == "table" else "metadata"
        db.execute(
            f"CREATE TABLE {table} (sha256 TEXT, sha1 TEXT, md5 TEXT, file_name TEXT, file_size INTEGER, package_id"
            " INTEGER)"
        )
        db.executemany(
            f"INSERT INTO {table} VALUES (?, ?, ?, ?, ?, ?)",
            [
                (HASH, "b" * 40, "c" * 32, "sample%.txt", 20, 42),
                ("D" * 64, "e" * 40, "f" * 32, "sample2.txt", 1, 43),
            ],
        )
        if request.param == "view":
            db.execute(
                "CREATE VIEW file AS SELECT UPPER(sha256) AS sha256, UPPER(sha1) AS sha1, UPPER(md5) AS md5, file_name,"
                " file_size, package_id FROM metadata"
            )
        db.commit()
    monkeypatch.setenv("MISP_NSRL_DB", str(path))


def test_filename_and_all_hashes_return_the_same_record(catalog):
    for kind, value in (("filename", "SAMPLE%.TXT"), ("sha256", HASH.lower()), ("sha1", "B" * 40), ("md5", "c" * 32)):
        result = nsrl.handler(query(kind, value))["results"]
        assert len(result["Object"]) == 1
        obj = result["Object"][0]
        assert obj["name"] == "file" and obj["ObjectReference"][0]["referenced_uuid"] == UUID
        attributes = {a["object_relation"]: a["value"] for a in obj["Attribute"]}
        assert attributes["filename"] == "sample%.txt" and attributes["sha256"] == HASH.lower()
        assert "first_seen" not in obj and "last_seen" not in obj


def test_empty_and_malformed_lookup(catalog):
    for value in ("sample", "' OR 1 = 1 --", "sample_.txt"):
        assert nsrl.handler(query("filename", value))["results"]["Object"] == []
    assert "Invalid SHA1" in nsrl.handler(query("sha1", "bad"))["error"]
    assert "max_results" in nsrl.handler(query("filename", "sample%.txt", max_results=101))["error"]


def test_missing_catalog_never_creates_database(tmp_path, monkeypatch):
    missing = tmp_path / "missing.sqlite"
    monkeypatch.setenv("MISP_NSRL_DB", str(missing))
    assert "MISP_NSRL_DB" in nsrl.handler(query("filename", "sample.txt"))["error"]
    assert not missing.exists()
