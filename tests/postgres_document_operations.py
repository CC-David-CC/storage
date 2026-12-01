"""Use the Files dispatch path with real PostgreSQL actors on a cloned database."""

from concurrent.futures import ThreadPoolExecutor
import base64
import hashlib
from pathlib import Path
import re
import sys
import tempfile
import time
import uuid

from cryptography.hazmat.primitives.asymmetric import ec
import psycopg

from webos_storage.http import FileGateway
from webos_storage.policy import Denied, Principal
from webos_storage.postgres_admission import PostgresAdmissionStore
from webos_storage.user_store import CommitUncertain, Conflict


database, mode = sys.argv[1:]
assert re.fullmatch(r'webos_qa_document_operations[0-9]{2}', database)
assert mode in ('legacy', 'postgres')


class RehearsalStore(PostgresAdmissionStore):
    clock = staticmethod(time.time)
    generated_projects = True
    versioned_writes = True
    initial_folders = ('Documents',)
    native_project_reader = None
    on_project_activity = None

    def __init__(self, state):
        self.state_root = state
        with psycopg.connect(dbname=database) as db:
            self.tree_epoch, = db.execute('SELECT epoch::text FROM webos_files.tree_authority').fetchone()
            self.admission_epoch, = db.execute('SELECT epoch::text FROM webos_files.admission_authority').fetchone()
            self.per_user_bytes, = db.execute('SELECT home_bytes FROM webos_files.tree_config').fetchone()

    def connection(self):
        db = psycopg.connect(dbname=database)
        db.execute('SET LOCAL ROLE webos_live_files')
        return db


def fixture():
    def encode(value):
        return base64.urlsafe_b64encode(value).decode().rstrip('=')
    point = ec.generate_private_key(ec.SECP256R1()).public_key().public_numbers()
    key = {name: encode(getattr(point, name).to_bytes(32, 'big')) for name in ('x', 'y')}
    subject = 'user:' + str(uuid.uuid4())
    session = uuid.uuid4()
    expires = int(time.time()) + 600
    with psycopg.connect(dbname=database) as db:
        db.execute("""
            INSERT INTO webos_identity.account(subject,username,password_hash,created)
            VALUES(%s,%s,'fixture-unusable',0)
        """, (subject, 'qareport' + session.hex[:16]))
        db.execute("""
            INSERT INTO webos_identity.registered_session(token_digest,sid,subject,account_generation,deadline,key_x,key_y)
            VALUES(%s,%s,%s,0,%s,%s,%s)
        """, (encode(hashlib.sha256(session.bytes).digest()), session, subject, expires, key['x'], key['y']))
    return Principal(subject, str(session), 'registered', key, expires)


def sha(value):
    return hashlib.sha256(value).hexdigest()


def expect(error, command):
    try:
        command()
    except error:
        return
    raise AssertionError(f'Expected {error.__name__}')


with tempfile.TemporaryDirectory(prefix='webos-docops-') as folder:
    state = Path(folder)
    store = RehearsalStore(state)
    gateway = FileGateway.__new__(FileGateway)
    gateway.store = store
    actor = fixture()
    store.ensure_user(actor)
    path = 'Documents/Résumé.txt'
    original = 'A\u00a0B\nç'.encode('utf-8')
    first = store.put(actor, path, original)

    def report(who, digest=first['sha256']):
        return gateway._dispatch(who, dict(resource='my-files', operation='word-count',
                                          path=path, previousSHA256=digest))

    if mode == 'legacy':
        outcome = report(actor)
        assert outcome['status'] == 'completed' and (state/'document-operations.sqlite3').is_file()
        assert store.read(actor, outcome['path'])['sha256'] == outcome['sha256']
        print('The serving base created a SQLite ledger even with PostgreSQL Files')
        sys.exit(0)

    def count():
        with psycopg.connect(dbname=database) as db:
            return db.execute('SELECT count(*) FROM webos_files.word_report WHERE subject=%s', (actor.sub,)).fetchone()[0]

    def interrupt_at(stage):
        def hook(current):
            if current == stage:
                raise InterruptedError('Synthetic interruption')
        return hook

    expect(Conflict, lambda: report(actor, '0'*64))
    expect(InterruptedError, lambda: store.word_count(actor, path, first['sha256'], phase=interrupt_at('published')))
    assert count() == 0 and len(store.list(actor, 'Documents')) == 1
    expect(CommitUncertain, lambda: store.word_count(actor, path, first['sha256'], phase=interrupt_at('completed')))
    assert count() == 1
    with ThreadPoolExecutor(max_workers=2) as pool:
        a, b = list(pool.map(report, [actor, actor]))
    assert a == b and count() == 1
    data = store.read(actor, a['path'])['bytes']
    assert sha(data) == a['sha256'] and b'Words (whitespace separated): 3\n' in data
    assert b'Lines: 2\n' in data and b'Characters (Unicode code points): 5\n' in data and b'UTF-8 bytes: 7\n' in data
    restarted = RehearsalStore(state)
    changed = restarted.put(actor, path, b'New source', previous_sha256=first['sha256'])
    assert restarted.word_count(actor, path, first['sha256']) == a

    with ThreadPoolExecutor(max_workers=2) as pool:
        c, d = list(pool.map(lambda _: report(actor, changed['sha256']), range(2)))
    assert c == d and c['path'] != a['path'] and count() == 2
    bystander = fixture()
    store.ensure_user(bystander)
    expect(FileNotFoundError, lambda: report(bystander))
    with store.connection() as runtime:
        assert runtime.execute("""
            SELECT row_security_active('webos_files.word_report'),
                has_table_privilege('webos_files.word_report','SELECT')
        """).fetchone() == (True, False)

    with psycopg.connect(dbname=database) as db:
        db.execute("UPDATE webos_files.home_permission SET allowed=false WHERE subject=%s AND operation='create'", (actor.sub,))
    expect(Denied, lambda: report(actor))
    with psycopg.connect(dbname=database) as db:
        db.execute("UPDATE webos_files.home_permission SET allowed=true WHERE subject=%s AND operation='create'", (actor.sub,))
    published = store.file_version(actor, a['path'], maximum_bytes=10_000)
    store.delete(actor, a['path'], previous_sha256=published['sha256'], previous_revision=published['acceptedRevision'])
    expect(Conflict, lambda: report(actor))
    assert count() == 2 and not (state/'document-operations.sqlite3').exists()
    (state/'document-operations.sqlite3').touch()
    expect(Conflict, lambda: report(actor, changed['sha256']))
    assert count() == 2
    print('PostgreSQL report recoveries, concurrency, scope and no local SQLite passed')
