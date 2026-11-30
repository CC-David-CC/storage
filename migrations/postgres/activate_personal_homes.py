"""Switch a stopped gateway checkpoint to PostgreSQL homes after lossless reconciliation."""
import argparse
from contextlib import ExitStack, closing
import fcntl
import json
import sqlite3
import uuid

from pathlib import Path
from import_personal_homes import run


def activate(root, database, maximum):
    with ExitStack() as stack:
        for name in ('.development.lock', 'storage-state/.storage.lock'):
            lock = stack.enter_context((root / name).open('rb'))
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        marker = json.loads((root / 'development.json').read_text())
        if (marker.get('schema'), marker.get('status'), marker.get('accountRegistry')) != (
                'webos-development-state/2', 'ready', 'postgresql'):
            raise ValueError('Expected a retained gateway with a PostgreSQL issuer')
        instance = str(uuid.UUID(marker['instanceId']))
        source = root / 'storage-state/permissions.sqlite3'
        with closing(sqlite3.connect(source.resolve(strict=True).as_uri()+'?mode=rw',uri=True)) as local:
            local.execute('PRAGMA foreign_keys=ON')
            local.execute('BEGIN IMMEDIATE')
            run(source, database, volume={'id':instance,'capacity':maximum,
                'origin':marker['origin'],'thumbprint':marker['issuerThumbprint']})
            # Gateway challenge, transfer, usage and move receipts stay intact.
            # Version 2 fences old binaries from serving an obsolete permission snapshot.
            local.execute('DROP TABLE IF EXISTS retired_homes')
            for table in ('permissions','users','metadata'):
                local.execute('DROP TABLE '+table)
            local.execute('CREATE TABLE metadata (version INTEGER PRIMARY KEY CHECK(version=2))')
            local.execute('INSERT INTO metadata VALUES(2)')
            local.execute('CREATE TABLE home_volume (singleton INTEGER PRIMARY KEY CHECK(singleton=1), id TEXT NOT NULL)')
            local.execute('INSERT INTO home_volume VALUES(1,?)',(instance,))
            local.commit()
    print('Gateway volume activated for PostgreSQL personal homes')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('gateway_root',type=Path)
    parser.add_argument('--database',required=True)
    parser.add_argument('--maximum-homes',type=int,default=1024)
    args = parser.parse_args()
    activate(args.gateway_root,args.database,args.maximum_homes)
