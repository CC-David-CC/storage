"""Migrate a stopped v2 Files volume, proving reconstructed names and original bytes before switching."""
import argparse
from contextlib import ExitStack, closing
import fcntl
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import stat
import uuid

import psycopg

BLOCK = 1024 * 1024
TREE = """
WITH RECURSIVE tree(subject,id,path,directory,size,digest) AS (
 SELECT subject,id,name,directory,size,digest FROM webos_files.current_entry WHERE parent IS NULL
 UNION ALL
 SELECT e.subject,e.id,t.path||'/'||e.name,e.directory,e.size,e.digest
   FROM tree t JOIN webos_files.current_entry e ON e.subject=t.subject AND e.parent=t.id
) SELECT subject,path,directory,size,digest FROM tree
"""

def scan(root):
    def fail(err):
        raise err
    if root.is_symlink() or not root.is_dir() or root.stat().st_uid!=os.geteuid() or stat.S_IMODE(root.stat().st_mode)!=0o700:
        raise ValueError('Expected an account directory in the checkpoint')
    for base, directories, files in os.walk(root, followlinks=False, onerror=fail):
        for name in sorted(directories + files):
            child = Path(base) / name
            rel = child.relative_to(root)
            info = child.lstat()
            if name.startswith('.') or len(str(rel).encode())>2048 or len(name.encode())>255 or any(
                    c in '/%?#\\' or ord(c)<32 or ord(c)==127 for c in name):
                raise ValueError('Unexpected entry in the stopped Files volume')
            directory = stat.S_ISDIR(info.st_mode)
            mode = 0o700 if directory else 0o600
            if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode)!=mode or (
                    not directory and (not stat.S_ISREG(info.st_mode) or info.st_nlink!=1 or info.st_size>134217728)):
                raise ValueError('Private, single-link files and private directories required')
            if 'user.codiserver.folder_move' in os.listxattr(child):
                raise ValueError('Resolve the recorded folder move before conversion')
            yield child, str(rel), directory

def load_content(db, path, importing):
    digest = hashlib.sha256()
    size = 0
    with path.open('rb') as stream:
        if importing:
            db.execute('TRUNCATE pg_temp.file_chunks')
            with db.cursor().copy('COPY pg_temp.file_chunks(part,body) FROM STDIN (FORMAT BINARY)') as copy:
                copy.set_types(['int4','bytea'])
                for index, block in enumerate(iter(lambda:stream.read(BLOCK), b'')):
                    copy.write_row((index,block)); digest.update(block); size+=len(block)
            db.execute("""
                INSERT INTO webos_files.content(bytes)
                SELECT coalesce(string_agg(body,''::bytea ORDER BY part),''::bytea) FROM pg_temp.file_chunks
                ON CONFLICT DO NOTHING
            """)
        else:
            for block in iter(lambda:stream.read(BLOCK), b''):
                digest.update(block); size+=len(block)
    return size,digest.hexdigest()

def activate(root, database):
    root = root.resolve(strict=True)
    marker = json.loads((root/'development.json').read_text())
    if (marker['status'],marker['accountRegistry'],marker['schema'])!=('ready','postgresql','webos-development-state/2'):
        raise ValueError('Expected a stopped registered gateway')
    with ExitStack() as stack:
        for name in ('.development.lock','storage-state/.storage.lock'):
            lock=stack.enter_context((root/name).open('rb'))
            fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        store = root/'storage-state/permissions.sqlite3'
        local=stack.enter_context(closing(sqlite3.connect(store.as_uri()+'?mode=rw',uri=True)))
        local.execute('BEGIN IMMEDIATE')
        if local.execute('SELECT version FROM metadata').fetchall()!=[(2,)] or local.execute(
                'SELECT id FROM home_volume').fetchall()!=[(marker['instanceId'],)]:
            raise ValueError('Expected an activated version 2 home checkpoint')
        for table in ('folder_move_receipts','folder_orphan_cleanups'):
            if local.execute('SELECT 1 FROM sqlite_schema WHERE name=?',(table,)).fetchone() and local.execute(
                    'SELECT 1 FROM '+table+" WHERE state!='done' LIMIT 1").fetchone():
                raise ValueError('Settle the pending folder operation before migration')
        users=root/'account-files/users'
        with psycopg.connect(database) as db:
            db.execute('SET LOCAL row_security=off')
            db.execute('LOCK TABLE webos_files.tree_authority, webos_files.home, webos_files.location, webos_files.item, webos_files.revision, webos_files.content IN SHARE ROW EXCLUSIVE MODE')
            if db.execute("""SELECT instance_id::text,origin,key_thumbprint FROM webos_files.volume
                               CROSS JOIN webos_identity.authority""").fetchall()!=[(marker['instanceId'],marker['origin'],marker['issuerThumbprint'])]:
                raise ValueError('Volume or issuer does not match checkpoint')
            epoch = db.execute('SELECT epoch FROM webos_files.tree_authority').fetchone()
            importing = epoch is None
            if importing:
                if db.execute('SELECT EXISTS(TABLE webos_files.item) OR EXISTS(TABLE webos_files.content)').fetchone()[0]:
                    raise ValueError('Unbound destination already contains file data')
                epoch = (uuid.uuid4(),)
                db.execute('INSERT INTO webos_files.tree_authority VALUES(true,%s)',epoch)
            db.execute('CREATE TEMP TABLE file_chunks(part integer PRIMARY KEY, body bytea NOT NULL) ON COMMIT DROP')
            homes = db.execute('''
                SELECT h.subject,h.state,r.subject IS NOT NULL FROM webos_files.home h
                LEFT JOIN webos_files.retired_home r USING(subject) ORDER BY h.subject
            ''').fetchall()
            expected={}
            directories={p.name for p in users.iterdir()}
            known={uuid.UUID(s[5:]).hex for s,_,_ in homes}
            if directories-known: raise ValueError('Archive contains an unknown account home')
            for subject,state,retired in homes:
                home=users/uuid.UUID(subject[5:]).hex
                if retired:
                    if home.name in directories:
                        raise ValueError('Finish removing the retired Files directory before conversion')
                    continue
                if state!='ready':
                    raise ValueError('Finish pending home provisioning before migration')
                for child,path,directory in scan(home):
                    size,digest=(None,None) if directory else load_content(db,child,importing)
                    expected[(subject,path)]=(directory,size,digest)
                    if importing:
                        item,=db.execute('SELECT webos_files.new_item(%s,%s,%s)',
                                         (subject,path.split('/'),directory)).fetchone()
                        if not directory:
                            db.execute('INSERT INTO webos_files.revision VALUES(%s,%s,1,%s,NULL,NULL)',(subject,item,digest))
            actual={(s,path):(d,size,sha) for s,path,d,size,sha in db.execute(TREE)}
            if actual!=expected or db.execute('SELECT count(*) FROM webos_files.item').fetchone()[0]!=len(actual):
                raise ValueError('Reconstructed tree differs from the checkpoint')
            files=[(k,v) for k,v in expected.items() if not v[0]]
            if db.execute('SELECT count(*) FROM webos_files.revision WHERE ordinal<>1 OR actor IS NOT NULL').fetchone()[0]:
                raise ValueError('Destination has independently accepted edits')
            for (subject,path),(_,size,sha) in files:
                original=users/uuid.UUID(subject[5:]).hex/path
                with original.open('rb') as stream:
                    for offset in range(0,size,BLOCK):
                        block,=db.execute('SELECT substring(bytes FROM %s FOR %s) FROM webos_files.content WHERE digest=%s',
                                          (offset+1,BLOCK,sha)).fetchone()
                        if block!=stream.read(BLOCK): raise ValueError('Restored binary content differs')
                    if stream.read(1): raise ValueError('File changed since inventory')
        # The database commits first. Re-running after interruption checks every original fact.
        local.execute('DROP TABLE metadata')
        local.execute('CREATE TABLE metadata(version integer PRIMARY KEY CHECK(version=3))')
        local.execute('INSERT INTO metadata VALUES(3)')
        local.execute('CREATE TABLE tree_authority(epoch text PRIMARY KEY)')
        local.execute('INSERT INTO tree_authority VALUES(?)',(str(epoch[0]),))
        local.commit()
        return {'homes':len(homes),'directories':len(expected)-len(files),'files':len(files),
                'bytes':sum(v[1] for _,v in files),'pathsAndBytesVerified':True,'localVersion':3}

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('gateway_root',type=Path)
    parser.add_argument('--database',required=True)
    args=parser.parse_args()
    print(json.dumps(activate(args.gateway_root,args.database)))
