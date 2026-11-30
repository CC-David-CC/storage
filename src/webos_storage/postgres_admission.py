"""PostgreSQL-backed authentication receipts and transfer reservations for Files."""
from contextlib import contextmanager
from dataclasses import dataclass
import secrets
import uuid

import psycopg

from .auth import Gatekeeper, window
from .policy import Denied, Principal, integer
from .postgres_tree import PostgresTreeStore
from .transfers import AllowanceExceeded, Quotas


class PostgresAdmissionStore(PostgresTreeStore):
    metadata_version = 4
    metadata_schema = (
        'CREATE TABLE metadata(version integer PRIMARY KEY CHECK(version=4))',
        *PostgresTreeStore.metadata_schema[1:],
        'CREATE TABLE admission_authority(epoch text PRIMARY KEY)',
    )

    def _initialize_metadata(self, local):
        super()._initialize_metadata(local)
        local.execute('INSERT INTO admission_authority VALUES(?)',(str(uuid.uuid4()),))

    def _verify_home_backend(self, db, local, new_volume):
        super()._verify_home_backend(db,local,new_volume)
        if local.execute("SELECT 1 FROM sqlite_schema WHERE type='table' AND name GLOB 'gateway_*'").fetchone():
            raise ValueError('SQL admission requires the retired SQLite gateway tables')
        self.admission_epoch, = local.execute('SELECT epoch FROM admission_authority').fetchone()
        if new_volume:
            db.execute('SELECT webos_files.start_empty_admission(%s,%s)',(self.tree_epoch,self.admission_epoch))
        if db.execute('SELECT epoch::text FROM webos_files.admission_authority').fetchall()!=[(self.admission_epoch,)]:
            raise ValueError('Private admission state and database checkpoint differ')
        protected = ['gateway_challenge','spent_grant','transfer_day','transfer_usage','active_transfer','transfer_session']
        for relation in protected:
            name='webos_files.'+relation
            if db.execute("SELECT row_security_active(%s::regclass),has_table_privilege(current_user,%s,'SELECT,INSERT,UPDATE,DELETE')",
                          (name,name)).fetchone()!=(True,False):
                raise ValueError('Admission requires a scoped runtime with row security')
        self.admission_limits, = db.execute("""
            SELECT challenge_capacity,owner_slots,shared_slots,owner_bytes,shared_bytes,per_use
            FROM webos_files.admission_limits WHERE singleton
        """).fetchall()

    @contextmanager
    def home_policy(self, principal):
        with super().home_policy(principal) as db:
            db.execute("SELECT set_config('webos_files.admission_epoch',%s,true)",(self.admission_epoch,))
            yield db

    @contextmanager
    def admission_connection(self):
        try:
            with self.connection() as db:
                db.execute("SELECT set_config('webos_files.admission_epoch',%s,true)",(self.admission_epoch,))
                yield db
        except psycopg.errors.InsufficientPrivilege as error:
            raise Denied('Gateway request refused') from error


class PostgresGatekeeper(Gatekeeper):
    def _check_store(self):
        if self.capacity!=self.store.admission_limits[0]:
            raise ValueError('Gateway challenge capacity differs from PostgreSQL')

    def _issue(self, thumb, request_sha):
        nonce = secrets.token_urlsafe(32)
        with self.store.admission_connection() as db:
            expires, = db.execute('SELECT webos_files.issue_challenge(%s,%s,%s)',(nonce,thumb,request_sha)).fetchone()
        return {'nonce':nonce,'request_sha256':request_sha,'expires_at':expires}

    def _spend(self, principal, confirmation, proof):
        with self.store.tree(principal) as db:
            started, = db.execute('SELECT webos_files.spend_grant(%s,%s,%s,%s,%s)',(
                confirmation['nonce'], confirmation['request_sha256'], confirmation['jti'], confirmation['exp'], proof['exp'])).fetchone()
            window(confirmation, started)
            window(proof, started)
        return started


@dataclass(frozen=True)
class AcceptedTransfer:
    id: str
    principal: Principal


class PostgresQuotas(Quotas):
    def _check_store(self):
        if self.store.admission_limits[1:] != (self.concurrent,self.shared_concurrent,self.daily,self.shared,self.per_use):
            raise ValueError('Gateway transfer limits differ from PostgreSQL')

    def begin(self, principal, amount):
        integer(amount,0,self.per_use)
        ticket = secrets.token_urlsafe(32)
        try:
            with self.store.tree(principal) as db:
                db.execute('SELECT webos_files.begin_transfer(%s,%s,%s)',(ticket,amount,principal.deadline))
        except psycopg.Error as error:
            if error.sqlstate=='WF429':
                raise AllowanceExceeded('Transfer allowance reached') from error
            raise
        return AcceptedTransfer(ticket,principal)

    def extend(self, transfer, amount):
        integer(amount,0,self.per_use)
        try:
            with self.store.tree(transfer.principal) as db:
                db.execute('SELECT webos_files.extend_transfer(%s,%s)',(transfer.id,amount))
        except psycopg.Error as error:
            if error.sqlstate=='WF429':
                raise AllowanceExceeded('Transfer allowance reached') from error
            raise

    def finish(self, transfer):
        with self.store.admission_connection() as db:
            db.execute("SELECT set_config('webos_files.subject',%s,true),set_config('webos_files.session',%s,true)",
                       (transfer.principal.sub,transfer.principal.sid))
            db.execute('SELECT webos_files.finish_transfer(%s)',(transfer.id,))
