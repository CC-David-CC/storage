"""Registered Files ownership and authorization with a PostgreSQL issuer and private file volume."""
from contextlib import contextmanager
import os
from pathlib import Path
import secrets
import uuid

import psycopg

from .policy import Denied
from .user_store import OPERATIONS, UserStore, private_directory


class PostgresHomeStore(UserStore):
    # The SQLite file still owns gateway transfer reservations and replay receipts.
    # A pre-conversion server refuses this version before serving any file.
    metadata_version = 2
    metadata_schema = (
        'CREATE TABLE metadata (version INTEGER PRIMARY KEY CHECK(version=2))',
        'CREATE TABLE home_volume (singleton INTEGER PRIMARY KEY CHECK(singleton=1), id TEXT NOT NULL)',
    )

    def __init__(self, state_root, data_root, *, issuer, service, instance_id, new_volume=False, **options):
        if not new_volume and not (Path(state_root) / 'permissions.sqlite3').is_file():
            raise ValueError('Retained gateway volume lacks its transfer database')
        self.service = service
        self.instance_id = str(uuid.UUID(instance_id))
        with issuer.transaction() as issuer_db, self.connection() as db:
            token = secrets.randbits(62)
            issuer_db.execute('SELECT pg_advisory_xact_lock(%s::bigint)', (token,))
            if db.execute('SELECT pg_try_advisory_xact_lock(%s::bigint)', (token,)).fetchone()[0]:
                raise ValueError('Files and issuer services must share the same database')
            active = db.execute("""
                SELECT row_security_active('webos_files.home'),
                       row_security_active('webos_files.home_permission'),
                       rolsuper OR rolbypassrls OR rolcreaterole,
                       has_table_privilege(current_user,'webos_files.home_permission','UPDATE'),
                       has_table_privilege(current_user,'webos_files.home','INSERT')
                  FROM pg_roles WHERE rolname=current_user
            """).fetchone()
            if active != (True, True, False, False, False):
                raise ValueError('Files requires a scoped runtime role with active row security')
            maximum = options.get('maximum_users', 1024)
            if new_volume:
                db.execute('SELECT webos_files.bind_empty_volume(%s,%s)', (self.instance_id, maximum))
            volume = db.execute('SELECT instance_id::text, maximum_homes FROM webos_files.volume').fetchall()
            if volume != [(self.instance_id, maximum)]:
                raise ValueError('Files database and gateway volume binding differ')
            super().__init__(state_root, data_root, **options)
            with self.db() as local:
                self._verify_home_backend(db, local, new_volume)

    def _verify_home_backend(self, db, local, new_volume):
        if local.execute('SELECT singleton,id FROM home_volume').fetchall() != [(1,self.instance_id)]:
            raise ValueError('Retained Files volume does not match its gateway')


    def _initialize_metadata(self, db):
        super()._initialize_metadata(db)
        db.execute('INSERT INTO home_volume VALUES(1,?)', (self.instance_id,))

    def connection(self):
        return psycopg.connect(service=self.service, connect_timeout=4,
                               options='-c search_path=pg_catalog -c lock_timeout=4000 -c statement_timeout=10000')

    @contextmanager
    def home_policy(self, principal):
        self._identity(principal)
        try:
            with self.connection() as db:
                db.execute("""
                    SELECT set_config('webos_files.subject', %s, true),
                           set_config('webos_files.session', %s, true),
                           set_config('webos_files.key_x', %s, true),
                           set_config('webos_files.key_y', %s, true)
                """, (principal.sub, str(uuid.UUID(principal.sid)), principal.key['x'], principal.key['y']))
                yield db
        except psycopg.errors.InsufficientPrivilege as exc:
            raise Denied('Registered Files access refused') from exc

    def ensure_user(self, principal, *, phase=lambda name: None):
        home_id = self._identity(principal)
        folder = self._home(home_id)
        with self.lock():
            with self.home_policy(principal) as db:
                state, = db.execute('SELECT webos_files.open_home()').fetchone()
            if state == 'pending':
                # Commit the reservation before writing starter folders. A restart
                # can finish the same pending home without adopting arbitrary files.
                with self.home_policy(principal) as db:
                    pending, = db.execute('SELECT webos_files.open_home()').fetchone()
                    if pending != 'pending':
                        raise ValueError('Home provisioning state changed')
                    self._prepare_home(folder, phase)
                    db.execute('SELECT webos_files.finish_home()')
                phase('ready')
            else:
                private_directory(folder)
        return {'subject':principal.sub, 'storageId':home_id, 'ready':True}

    def _authorized(self, db, principal, operation):
        home_id = self._identity(principal)
        if operation not in OPERATIONS:
            raise Denied('Unknown personal Files operation')
        result = db.execute("""
            SELECT webos_files.permits(p.operation)
              FROM webos_files.home h JOIN webos_files.home_permission p USING(subject)
             WHERE h.subject=%s AND h.enabled AND h.state='ready' AND p.operation=%s AND p.allowed
        """, (principal.sub, operation)).fetchone()
        if result != (True,):
            raise Denied('Storage operation not permitted')
        folder = private_directory(self._home(home_id))
        return os.open(folder, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)

    def set_permission(self, subject, operation, allowed):
        raise PermissionError('Personal Files permissions require the PostgreSQL operator role')

    def set_enabled(self, subject, enabled):
        raise PermissionError('Personal Files policy requires the PostgreSQL operator role')
