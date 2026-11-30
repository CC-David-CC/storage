"""Exercise initial import rollback and incompatible reimports in a disposable database."""
import json
import shutil
import sqlite3
import subprocess
import sys
import tempfile
from pathlib import Path

checkpoint = Path(sys.argv[1]).resolve(strict=True)
database = sys.argv[2]
if not database.startswith('webos_qa_restore_'):
    raise ValueError('This rehearsal needs a restored qualification database')
importer = Path(__file__).resolve().parents[1] / 'migrations/postgres/import_personal_homes.py'

def replay(source):
    return subprocess.run([sys.executable, str(importer), str(source), '--database', database],
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)

def counts():
    stmt = 'SELECT (SELECT count(*) FROM webos_files.home),(SELECT count(*) FROM webos_files.home_permission)'
    return subprocess.check_output(['psql','-XqAt','-v','ON_ERROR_STOP=1','-d',database,'-c',stmt],text=True).strip()

if counts() == '0|0':
    with tempfile.TemporaryDirectory(dir=checkpoint.parent) as work:
        damaged = Path(work) / 'wrong-directory.sqlite3'
        shutil.copyfile(checkpoint, damaged)
        with sqlite3.connect(damaged) as copy:
            copy.execute("UPDATE users SET home_id='00000000000000000000000000000000' WHERE rowid=(SELECT min(rowid) FROM users)")
        failed = replay(damaged)
        assert failed.returncode and 'Reconstructed personal homes or permissions differ' in failed.stderr
        assert counts() == '0|0'
        print('first import failed reconciliation and rolled back both relations')

accepted = replay(checkpoint)
accepted.check_returncode()
result = json.loads(accepted.stdout)
if result['homes'] < 2 or not result['permissions']:
    raise ValueError('Checkpoint must contain multiple homes and grants')
changes = {
    'directory-mismatch': "UPDATE users SET home_id='00000000000000000000000000000000' WHERE rowid=(SELECT min(rowid) FROM users)",
    'lost-grant': 'DELETE FROM permissions WHERE rowid=(SELECT min(rowid) FROM permissions)',
    'changed-permission': 'UPDATE permissions SET allowed=1-allowed WHERE rowid=(SELECT min(rowid) FROM permissions)',
    'unexpected-resource': "UPDATE permissions SET resource='another-resource' WHERE rowid=(SELECT min(rowid) FROM permissions)",
    'invalid-operation': "UPDATE permissions SET operation=char(10)||'read' WHERE rowid=(SELECT min(rowid) FROM permissions)",
}
with tempfile.TemporaryDirectory(dir=checkpoint.parent) as work:
    for case, change in changes.items():
        candidate = Path(work) / (case + '.sqlite3')
        shutil.copyfile(checkpoint, candidate)
        with sqlite3.connect(candidate) as copy:
            if copy.execute(change).rowcount != 1:
                raise ValueError('Fixture change did not affect exactly one row')
        rejected = replay(candidate)
        reason = 'Invalid checkpoint value' if case == 'invalid-operation' else 'Reconstructed personal homes or permissions differ'
        if rejected.returncode == 0 or reason not in rejected.stderr:
            raise AssertionError('Unexpected verdict for ' + case)
        intact = replay(checkpoint)
        intact.check_returncode()
        assert json.loads(intact.stdout) == result
        print(case, 'rejected; accepted relations retained')
