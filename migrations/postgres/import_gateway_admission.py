"""Import and verify a stopped v3 Files volume under its PostgreSQL migration role."""
import argparse
from contextlib import ExitStack, closing
import fcntl
import json
from pathlib import Path
import sqlite3

import psycopg

# The SQLite tables and their PostgreSQL reconstruction expose exactly these fields.
SOURCES = (
    ('gateway_challenges', 'gateway_challenge', 'nonce,key_thumb,request_sha,expires',
     'text,text,text,bigint'),
    ('gateway_used_grants', 'spent_grant', 'id,expires', 'text,bigint'),
    ('gateway_usage', 'gateway_usage_export', 'day,subject,bytes', 'bigint,text,bigint'),
    ('gateway_active_uses', 'active_transfer', 'id,subject,day,reserved,expires',
     'text,text,bigint,bigint,bigint'),
)

def import_admission(root, database):
    root = root.resolve(strict=True)
    with ExitStack() as stack:
        for name in ('.development.lock', 'storage-state/.storage.lock'):
            handle = stack.enter_context((root / name).open('rb'))
            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        marker = json.loads((root / 'development.json').read_text())
        source = root / 'storage-state/permissions.sqlite3'
        local = stack.enter_context(closing(sqlite3.connect(source.as_uri()+'?mode=ro', uri=True)))
        local.execute('BEGIN')
        if (marker.get('status')!='ready' or marker.get('accountRegistry')!='postgresql'
                or local.execute('SELECT version FROM metadata').fetchall()!=[(3,)]
                or local.execute('SELECT id FROM home_volume').fetchall()!=[(marker['instanceId'],)]
                or any(local.execute(f'SELECT version FROM {table}').fetchall()!=[(1,)]
                       for table in ('gateway_auth_metadata','gateway_transfer_metadata'))):
            raise ValueError('Expected a compatible stopped gateway')
        epoch, = local.execute('SELECT epoch FROM tree_authority').fetchone()
        db = stack.enter_context(psycopg.connect(dbname=database))
        db.execute('SET LOCAL ROLE webos_schema_owner')
        db.execute('SET LOCAL search_path=pg_catalog')
        db.execute('LOCK TABLE webos_files.admission_checkpoint,webos_files.gateway_challenge,webos_files.spent_grant,webos_files.transfer_day,webos_files.transfer_usage,webos_files.active_transfer IN EXCLUSIVE MODE')
        if db.execute('SELECT v.instance_id::text,t.epoch::text FROM webos_files.volume v JOIN webos_files.tree_authority t USING(singleton)').fetchall()!=[(marker['instanceId'],epoch)]:
            raise ValueError('The private gateway and SQL tree belong to different checkpoints')
        prior = db.execute('SELECT tree_epoch::text FROM webos_files.admission_checkpoint').fetchall()
        if prior and prior!=[(epoch,)]:
            raise ValueError('Different admission checkpoint is already registered')
        counts = {}
        for src, dest, fields, types in SOURCES:
            names = fields.split(',')
            columns = ','.join(f'{col} {kind} NOT NULL' for col,kind in zip(names,types.split(','),strict=True))
            db.execute(f'CREATE TEMP TABLE {src} ({columns}) ON COMMIT DROP')
            with db.cursor().copy(f'COPY pg_temp.{src} FROM STDIN') as copy:
                for row in local.execute(f'SELECT {fields} FROM {src}'):
                    copy.write_row(row)
            counts[src], = db.execute(f'SELECT count(*) FROM pg_temp.{src}').fetchone()
            if not prior:
                if db.execute(f'SELECT EXISTS(SELECT FROM webos_files.{dest})').fetchone()[0]:
                    raise ValueError('Refusing to overlay unmarked admission data')
                if src=='gateway_usage':
                    db.execute("INSERT INTO webos_files.transfer_day SELECT day FROM pg_temp.gateway_usage WHERE subject='*'")
                    db.execute("INSERT INTO webos_files.transfer_usage SELECT * FROM pg_temp.gateway_usage WHERE subject<>'*'")
                else:
                    db.execute(f'INSERT INTO webos_files.{dest} ({fields}) SELECT {fields} FROM pg_temp.{src}')
            if db.execute(f'''SELECT EXISTS((TABLE pg_temp.{src} EXCEPT ALL SELECT {fields} FROM webos_files.{dest})
                    UNION ALL (SELECT {fields} FROM webos_files.{dest} EXCEPT ALL TABLE pg_temp.{src}))''').fetchone()[0]:
                raise ValueError('Reconstructed rows differ in '+src)
        if db.execute('''SELECT EXISTS(SELECT FROM webos_files.active_transfer a
                JOIN webos_files.transfer_usage u USING(day,subject)
                GROUP BY a.day,a.subject,u.bytes HAVING sum(a.reserved)>u.bytes)''').fetchone()[0]:
            raise ValueError('Active transfer reservations exceed accounted bytes')
        if not prior:
            db.execute('INSERT INTO webos_files.admission_checkpoint VALUES(true,%s)',(epoch,))
        return {'firstImport':not bool(prior), 'reconstructed':counts, 'bidirectionalComparison':True}

if __name__=='__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('volume',type=Path)
    parser.add_argument('database')
    args=parser.parse_args()
    print(json.dumps(import_admission(args.volume,args.database)))
