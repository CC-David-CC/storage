"""Import a quiescent UserStore ownership and ACL checkpoint through an operator's psql connection."""
import argparse
import csv
import hashlib
import io
import json
import re
import sqlite3
import subprocess
from contextlib import closing
from pathlib import Path


def copy_rows(table, rows):
    out = io.StringIO(newline='')
    writer = csv.writer(out, quoting=csv.QUOTE_ALL, lineterminator='\n')
    for row in rows:
        # These columns are identifiers, enum labels or integers. Keep the
        # psql COPY stream single-line even if a source database is damaged.
        if any(type(value) is not int and
               (not isinstance(value, str) or not re.fullmatch('[a-z0-9:-]+', value)) for value in row):
            raise ValueError('Invalid checkpoint value in ' + table)
        writer.writerow(row)
    return 'COPY ' + table + ' FROM STDIN WITH (FORMAT csv);\n' + out.getvalue() + '\\.\n'


def run(source, database, *, volume=None, psql=('psql',), rehearse=False):
    with closing(sqlite3.connect(source.resolve(strict=True).as_uri() + '?mode=ro', uri=True)) as old:
        old.execute('BEGIN')
        if old.execute('PRAGMA integrity_check').fetchall() != [('ok',)] or old.execute('PRAGMA foreign_key_check').fetchall():
            raise ValueError('Source integrity check failed')
        if old.execute('SELECT version FROM metadata').fetchall() != [(1,)]:
            raise ValueError('Unexpected File permissions version')
        homes = old.execute('SELECT subject,home_id,state,enabled,created FROM users ORDER BY subject').fetchall()
        retired = []
        if old.execute("SELECT 1 FROM sqlite_schema WHERE type='table' AND name='retired_homes'").fetchone():
            retired = old.execute('SELECT subject FROM retired_homes ORDER BY subject').fetchall()
        permissions = old.execute('SELECT subject,resource,operation,allowed FROM permissions ORDER BY 1,2,3').fetchall()
    digest = hashlib.sha256(json.dumps([homes, permissions, retired], separators=(',', ':')).encode()).hexdigest()
    sql = """
BEGIN;
SET LOCAL row_security = off;
LOCK TABLE webos_files.home, webos_files.home_permission,webos_files.retired_home,webos_files.home_import IN SHARE ROW EXCLUSIVE MODE;
CREATE TEMP TABLE source_home (
  subject text PRIMARY KEY, home_id text NOT NULL UNIQUE, state text NOT NULL,
  enabled integer NOT NULL CHECK(enabled IN (0,1)), created bigint NOT NULL
) ON COMMIT DROP;
CREATE TEMP TABLE source_retired (subject text PRIMARY KEY REFERENCES source_home) ON COMMIT DROP;
CREATE TEMP TABLE source_permission (
  subject text NOT NULL REFERENCES source_home, resource text NOT NULL, operation text NOT NULL,
  allowed integer NOT NULL CHECK(allowed IN (0,1)), PRIMARY KEY(subject,resource,operation)
) ON COMMIT DROP;
"""
    sql += copy_rows('source_home', homes) + copy_rows('source_retired', retired) + copy_rows('source_permission', permissions)
    sql += """
DO $import$
BEGIN
    IF NOT EXISTS (SELECT FROM webos_files.home) THEN
        -- Historical homes keep their immutable subjects even after the registry
        -- released a username. A subject reservation cannot authenticate a user.
        INSERT INTO webos_identity.subject SELECT subject FROM source_home ON CONFLICT DO NOTHING;
        INSERT INTO webos_files.home SELECT subject,state,enabled::boolean,created FROM source_home;
        INSERT INTO webos_files.home_permission SELECT subject,operation,allowed::boolean FROM source_permission;
    END IF;
    IF NOT EXISTS(TABLE webos_files.home_import) THEN
        -- An earlier gateway may already have imported all homes and ACLs but
        -- lacked the independent retirement relation. Recover missing markers
        -- only during this first fully compared checkpoint.
        INSERT INTO webos_files.retired_home SELECT subject FROM source_retired ON CONFLICT DO NOTHING;
    END IF;
END;
$import$;
CREATE TEMP VIEW reconstructed_home AS
    SELECT subject, replace(substr(subject,6),'-','') AS home_id, state, enabled::integer, created FROM webos_files.home;
CREATE TEMP VIEW reconstructed_permission AS
    SELECT subject,'my-files'::text AS resource,operation,allowed::integer FROM webos_files.home_permission;
DO $compare$
BEGIN
    IF EXISTS ((TABLE source_home EXCEPT ALL TABLE reconstructed_home)
               UNION ALL (TABLE reconstructed_home EXCEPT ALL TABLE source_home))
    OR EXISTS ((TABLE source_retired EXCEPT ALL TABLE webos_files.retired_home)
               UNION ALL (TABLE webos_files.retired_home EXCEPT ALL TABLE source_retired))
    OR EXISTS ((TABLE source_permission EXCEPT ALL TABLE reconstructed_permission)
               UNION ALL (TABLE reconstructed_permission EXCEPT ALL TABLE source_permission)) THEN
        RAISE EXCEPTION 'Reconstructed personal homes or permissions differ from the supplied checkpoint';
    END IF;
END;
$compare$;
"""
    args = [*psql,'-Xq','-v','ON_ERROR_STOP=1','--dbname',database]
    args.extend(['-v', 'home_digest=' + digest])
    sql += r"""
INSERT INTO webos_files.home_import VALUES(true,decode(:'home_digest','hex')) ON CONFLICT DO NOTHING;
SELECT source_digest=decode(:'home_digest','hex') AS matches FROM webos_files.home_import \gset
\if :matches
\else
DO $$ BEGIN RAISE EXCEPTION 'A different personal home checkpoint was already accepted'; END $$;
\endif
"""
    if volume:
        for name, value in volume.items():
            args.extend(['-v', name + '=' + str(value)])
        sql += """
LOCK TABLE webos_files.volume IN SHARE ROW EXCLUSIVE MODE;
CREATE TEMP TABLE expected_volume ON COMMIT DROP AS SELECT :'id'::uuid AS id, :'capacity'::integer AS capacity,
   :'origin' AS origin, :'thumbprint' AS thumbprint;
INSERT INTO webos_files.volume(instance_id,maximum_homes) SELECT id,capacity FROM expected_volume
   ON CONFLICT(singleton) DO NOTHING;
DO $binding$
BEGIN
    IF NOT EXISTS(SELECT FROM expected_volume v JOIN webos_files.volume b
         ON b.instance_id=v.id AND b.maximum_homes=v.capacity
         JOIN webos_identity.authority a ON a.origin=v.origin AND a.key_thumbprint=v.thumbprint) THEN
        RAISE EXCEPTION 'Checkpoint does not match the bound Files volume or issuer';
    END IF;
END;
$binding$;
"""
    sql += 'ROLLBACK;\n' if rehearse else 'COMMIT;\n'
    subprocess.run(args, text=True, input=sql, check=True)
    print(json.dumps({'homes':len(homes), 'permissions':len(permissions), 'retiredHomes':len(retired),
                      'bidirectionalEquality':True}))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('source', type=Path)
    parser.add_argument('--database', required=True, help='Protected libpq service or local database name')
    parser.add_argument('--rehearse', action='store_true', help='Compare all relations and roll back the import')
    args = parser.parse_args()
    run(args.source, args.database, rehearse=args.rehearse)
