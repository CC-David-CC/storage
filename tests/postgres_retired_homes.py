"""Rehearse an older home checkpoint upgrade, retired Files fences and ordinary tree import."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import uuid

import psycopg

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "migrations/postgres"))
from activate_file_tree import activate as activate_tree
from activate_personal_homes import activate as activate_homes
from import_personal_homes import run as replay

os.umask(0o077)
database = sys.argv[1]
if not database.startswith("webos_qa_restore_"):
    raise ValueError("Expected an isolated qualification database")
with psycopg.connect(dbname=database) as db:
    assert not db.execute("SELECT EXISTS(TABLE webos_files.home) OR EXISTS(TABLE webos_files.volume)").fetchone()[0]
    origin, thumb = db.execute("SELECT origin,key_thumbprint FROM webos_identity.authority").fetchone()
    active, retired = ["user:" + str(uuid.uuid4()) for _ in range(2)]
    # Before migration 019, the older importer already stored both homes and the
    # current permissions but could not store the permanent retirement fact.
    for subject, enabled in ((active, True), (retired, False)):
        db.execute("INSERT INTO webos_identity.subject VALUES(%s)", (subject,))
        db.execute("INSERT INTO webos_files.home VALUES(%s,'ready',%s,0)", (subject, enabled))
    db.execute("INSERT INTO webos_files.home_permission VALUES(%s,'read',true)", (active,))
with tempfile.TemporaryDirectory() as work:
    root = Path(work)
    folder = root / "storage-state"
    folder.mkdir()
    (folder / ".storage.lock").touch()
    (root / ".development.lock").touch()
    marker = dict(schema="webos-development-state/2",accountRegistry="postgresql",status="ready",
                  origin=origin,issuerThumbprint=thumb,instanceId=str(uuid.uuid4()))
    (root / "development.json").write_text(json.dumps(marker))
    source = folder / "permissions.sqlite3"
    with sqlite3.connect(source) as old:
        old.executescript("""
          CREATE TABLE metadata(version INTEGER PRIMARY KEY); INSERT INTO metadata VALUES(1);
          CREATE TABLE users(subject TEXT PRIMARY KEY,home_id TEXT UNIQUE,state TEXT,enabled INTEGER,created INTEGER);
          CREATE TABLE permissions(subject TEXT REFERENCES users,resource TEXT,operation TEXT,allowed INTEGER);
          CREATE TABLE retired_homes(subject TEXT PRIMARY KEY REFERENCES users);
        """)
        old.executemany("INSERT INTO users VALUES(?,?,'ready',?,0)",
                        [(s,uuid.UUID(s[5:]).hex,enabled) for s,enabled in ((active,1),(retired,0))])
        old.execute("INSERT INTO permissions VALUES(?,'my-files','read',1)",(active,))
        old.execute("INSERT INTO retired_homes VALUES(?)",(retired,))
    archive = root / "home-checkpoint.sqlite3"
    shutil.copyfile(source, archive)
    home = root / "account-files/users" / uuid.UUID(active[5:]).hex
    home.mkdir(parents=True)
    content = b"Fictional lease attachment\n"
    (home / "lease.txt").write_bytes(content)
    activate_homes(root, database, 2)
    replay(archive, database)
    with sqlite3.connect(source) as local:
        assert not local.execute("SELECT 1 FROM sqlite_schema WHERE name='retired_homes'").fetchone()
    with psycopg.connect(dbname=database) as db:
        assert db.execute("TABLE webos_files.retired_home").fetchall() == [(retired,)]
        for sql in ("UPDATE webos_files.home SET enabled=true WHERE subject=%s",
                    "INSERT INTO webos_files.home_permission VALUES(%s,'read',true)"):
            try:
                with db.transaction():
                    db.execute(sql,(retired,))
            except psycopg.errors.CheckViolation:
                pass
            else:
                raise AssertionError("An old subject regained Files authority")
    bad = root / "omitted.sqlite3"
    shutil.copyfile(archive, bad)
    with sqlite3.connect(bad) as old:
        old.execute("DELETE FROM retired_homes")
    try:
        replay(bad, database)
    except subprocess.CalledProcessError:
        pass
    else:
        raise AssertionError("Accepted the loss of a retirement marker")
    retired_dir = home.parent / uuid.UUID(retired[5:]).hex
    retired_dir.mkdir()
    try:
        activate_tree(root, 'dbname='+database)
    except ValueError as error:
        assert "retired Files directory" in str(error)
    else:
        raise AssertionError("Discarded a leftover retired home")
    retired_dir.rmdir()
    report = activate_tree(root, 'dbname='+database)
    assert report["pathsAndBytesVerified"] and report["files"] == 1 and report["bytes"] == len(content)
    with psycopg.connect(dbname=database) as db:
        assert db.execute("SELECT digest FROM webos_files.content").fetchall() == [(hashlib.sha256(content).hexdigest(),)]
    print(json.dumps(dict(olderCheckpointUpgraded=True, duplicateImport=True, missingMarkerRejected=True,
                          staleDirectoryRejected=True, retiredCannotBeReenabled=True, retiredACLRejected=True,
                          tree=report)))
