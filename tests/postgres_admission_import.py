"""Exercise the exporter and rollback with non-empty synthetic in-flight requests."""
import base64
import hashlib
import json
import shutil
import sqlite3
import sys
from pathlib import Path

import psycopg
from import_gateway_admission import import_admission

source, scratch = map(Path,sys.argv[1:3])
database = sys.argv[3]
if database != 'webos_qa_restore_20261130_admissionfixture01':
    raise ValueError('Dedicated admission fixture database required')
scratch.mkdir(mode=0o700)
(scratch/'storage-state').mkdir(mode=0o700)
for name in ['.development.lock','storage-state/.storage.lock']:
    (scratch/name).touch(mode=0o600)
shutil.copy2(source/'development.json',scratch/'development.json')
path=scratch/'storage-state/permissions.sqlite3'
with sqlite3.connect((source/'storage-state/permissions.sqlite3').as_uri()+'?mode=ro',uri=True) as before, sqlite3.connect(path) as after:
    before.backup(after)

def identifier(label):
    return base64.urlsafe_b64encode(hashlib.sha256(label.encode()).digest()).decode().rstrip('=')

def check_failure(fragment):
    try:
        import_admission(scratch,database)
    except ValueError as error:
        assert fragment in str(error)
    else:
        raise AssertionError('Expected an unaccepted checkpoint')

with psycopg.connect(dbname=database) as db:
    subjects=[row[0] for row in db.execute('SELECT subject FROM webos_identity.subject ORDER BY subject LIMIT 2')]
assert len(subjects)==2
with sqlite3.connect(path) as fixture:
    for table in ['gateway_challenges','gateway_used_grants','gateway_active_uses','gateway_usage']:
        fixture.execute(f'DELETE FROM {table}')
    fixture.executemany('INSERT INTO gateway_challenges VALUES(?,?,?,?)', [
        (identifier(k),identifier('key'),identifier(k+' bytes'),2_000_000_000) for k in ['one','two']])
    fixture.execute('INSERT INTO gateway_used_grants VALUES(?,?)',(identifier('spent'),2_000_000_000))
    fixture.executemany('INSERT INTO gateway_usage VALUES(?,?,?)',[
        (20000,'*',36),(20000,subjects[0],12),(20000,subjects[1],23),(20001,'*',0)])
    fixture.execute('INSERT INTO gateway_active_uses VALUES(?,?,?,?,?)',(identifier('active'),subjects[1],20000,24,2_000_000_000))

check_failure('Reconstructed rows differ in gateway_usage')
with sqlite3.connect(path) as fixture:
    fixture.execute("UPDATE gateway_usage SET bytes=35 WHERE day=20000 AND subject='*'")
check_failure('reservations exceed')
with psycopg.connect(dbname=database) as db:
    for table in ['gateway_challenge','spent_grant','transfer_day','transfer_usage','active_transfer','admission_checkpoint']:
        assert db.execute(f'SELECT count(*) FROM webos_files.{table}').fetchone()==(0,)
with sqlite3.connect(path) as fixture:
    fixture.execute('UPDATE gateway_active_uses SET reserved=17')
first=import_admission(scratch,database)
again=import_admission(scratch,database)
assert first['firstImport'] and not again['firstImport'] and first['reconstructed']==again['reconstructed']
with sqlite3.connect(path) as fixture:
    fixture.execute('UPDATE gateway_used_grants SET expires=expires+1')
check_failure('gateway_used_grants')
with psycopg.connect(dbname=database) as db:
    assert db.execute('SELECT expires FROM webos_files.spent_grant').fetchall()==[(2_000_000_000,)]
    db.execute('SET LOCAL ROLE webos_qa_files')
    for table in ['gateway_challenge','spent_grant','transfer_day','transfer_usage','active_transfer']:
        assert db.execute("SELECT row_security_active(%s::regclass),has_table_privilege(current_user,%s,'SELECT,INSERT,UPDATE,DELETE')",
                          ('webos_files.'+table,)*2).fetchone()==(True,False)
print(json.dumps({'counts':first['reconstructed'],'wrongSharedTotalRolledBack':True,'overspentSlotRolledBack':True,
                 'zeroDayRoundTrip':True,'identicalRetry':True,'changedRetryRefused':True,'noDirectRuntimeGrants':True}))
