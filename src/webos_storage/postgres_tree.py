"""SQL-authoritative personal file tree and content revisions for the signed Files gateway."""
from contextlib import contextmanager
import hashlib
import io
import os
import re
import tempfile
import uuid

import psycopg

from .policy import Denied, integer, parts
from .postgres_homes import PostgresHomeStore
from .user_store import CommitUncertain, Conflict, _guard_mutation, _mark_mutated, _word_count_input, _word_count_output

BLOCK = 1024 * 1024
MAX_FILE = 128 * BLOCK


class PostgresTreeStore(PostgresHomeStore):
    native_project_reader = None
    generated_projects = False
    on_project_activity = None
    supports_accepted_revisions = True
    metadata_version = 3
    metadata_schema = ('CREATE TABLE metadata(version integer PRIMARY KEY CHECK(version=3))',
                       PostgresHomeStore.metadata_schema[1],
                       'CREATE TABLE tree_authority(epoch text PRIMARY KEY)')

    def _initialize_metadata(self, local):
        super()._initialize_metadata(local)
        local.execute('INSERT INTO tree_authority VALUES(?)', (str(uuid.uuid4()),))

    def _verify_home_backend(self, db, local, new_volume):
        super()._verify_home_backend(db, local, new_volume)
        epoch, = local.execute('SELECT epoch FROM tree_authority').fetchone()
        if new_volume:
            db.execute('SELECT webos_files.start_empty_tree(%s)', (epoch,))
        if db.execute('SELECT epoch::text FROM webos_files.tree_authority').fetchall()!=[(epoch,)]:
            raise ValueError('Retained file tree does not match its database checkpoint')
        self.tree_epoch = epoch
        self.versioned_writes, = db.execute(
            "SELECT to_regprocedure('webos_files.accept_file(text[],text,bytea,text,text)') IS NOT NULL"
        ).fetchone()
        self.generated_projects, = db.execute(
            "SELECT to_regprocedure('webos_files.accept_transfer(text[],text,bytea,text,text)') IS NOT NULL"
        ).fetchone()
        limits=(self.per_user_bytes,self.per_user_entries,self.total_bytes,self.total_entries)
        if db.execute('SELECT home_bytes,home_entries,total_bytes,total_entries FROM webos_files.tree_config').fetchall()!=[limits]:
            raise ValueError('Gateway and database file quotas differ')

    def _check_startup_files(self):
        # The preceding volume can be retained offline. It is never an input to SQL reads.
        return

    def _authorized(self, db, principal, operation):
        raise Denied('Filesystem-only maintenance requires the matching offline volume')

    @contextmanager
    def tree(self, principal):
        try:
            with self.home_policy(principal) as db:
                db.execute("SELECT set_config('webos_files.tree_epoch',%s,true)", (self.tree_epoch,))
                yield db
        except psycopg.Error as exc:
            if exc.sqlstate=='WF404':
                raise FileNotFoundError('Account path missing') from exc
            if exc.sqlstate in ('WF409','23505','23503','23514'):
                raise Conflict('File changed or destination unavailable') from exc
            if exc.sqlstate=='22023':
                raise Denied('File content or path refused') from exc
            raise

    @contextmanager
    def mutation(self, principal):
        committing=False
        try:
            with self.tree(principal) as db:
                yield db
                committing=True
        except Exception as exc:
            if committing:
                raise CommitUncertain('File commit outcome uncertain; check accepted revision') from exc
            raise

    def check_permissions(self, principal, operations):
        with self.tree(principal) as db:
            for op in operations:
                if db.execute('SELECT webos_files.permits(%s)',(op,)).fetchone()!=(True,):
                    raise Denied('Storage operation not permitted')

    def ensure_user(self, principal, *, phase=lambda name: None):
        home = self._identity(principal)
        with self.tree(principal) as db:
            # First access from concurrent Files windows must see the same initialized home.
            db.execute('SELECT pg_advisory_xact_lock(4832,hashtext(%s))',(principal.sub,))
            state,=db.execute('SELECT webos_files.open_home()').fetchone()
            if state=='pending':
                db.execute('SELECT webos_files.finish_tree_home(%s::text[])',(list(self.initial_folders),))
        if self.on_project_activity:
            self.on_project_activity(principal)
        return {'subject':principal.sub,'storageId':home,'ready':True}

    def list(self, principal, path=''):
        with self.tree(principal) as db:
            rows=db.execute('SELECT * FROM webos_files.list_directory(%s::text[])',(list(parts(path)),))
            return [{'name':name,'directory':folder,'bytes':size} for name,folder,size in rows]

    @staticmethod
    def _info(db, names, limit):
        row=db.execute('SELECT * FROM webos_files.file_info(%s::text[])',(names,)).fetchone()
        if row[3]>limit:
            raise Denied('File size limit exceeded')
        return row

    def file_identity(self, principal, path, *, maximum_bytes):
        with self.tree(principal) as db:
            item,version,digest,size=self._info(db,list(parts(path)),integer(maximum_bytes,1,self.per_user_bytes))
        return item,version,size,digest

    def file_version(self, principal, path, *, maximum_bytes):
        item, ordinal, size, digest = self.file_identity(principal, path, maximum_bytes=maximum_bytes)
        return {'bytes': size, 'sha256': digest, 'acceptedRevision': f'{item}.{ordinal}'}

    def version_batch(self, principal, paths, *, maximum_total_bytes=32*BLOCK):
        remaining=integer(maximum_total_bytes,1,32*BLOCK)
        if not isinstance(paths,list) or not 1<=len(paths)<=16 or any(not parts(path) for path in paths):
            raise Denied('A bounded group of file paths is required')
        if len(set(paths))!=len(paths) or sum(len(path.encode()) for path in paths)>8192:
            raise Denied('Unique and bounded file paths required')
        entries=[]
        for path in paths:
            try:
                _,_,size,digest=self.file_identity(principal,path,maximum_bytes=min(MAX_FILE,self.per_user_bytes))
            except FileNotFoundError:
                size=None
            if size is None or size>remaining:
                entries.append({'path':path,'deferred':True})
            else:
                remaining-=size
                entries.append({'path':path,'sha256':digest,'bytes':size})
        return entries

    def open_read_snapshot(self, principal, path, *, maximum_bytes):
        fd, size, digest, _ = self.open_revision_snapshot(principal, path, maximum_bytes=maximum_bytes)
        return fd, size, digest

    def open_revision_snapshot(self, principal, path, *, maximum_bytes):
        names=list(parts(path))
        with tempfile.TemporaryFile(mode='w+b',dir=self.state_root) as stream:
            with self.tree(principal) as db:
                item,version,digest,size=self._copy_revision(db,names,stream,maximum_bytes)
            stream.seek(0)
            return os.dup(stream.fileno()),size,digest,f'{item}.{version}'

    def _copy_revision(self, db, names, stream, maximum_bytes):
        item,version,digest,size=self._info(db,names,integer(maximum_bytes,1,self.per_user_bytes))
        actual=hashlib.sha256()
        generated = None
        if self.generated_projects:
            generated, = db.execute('SELECT webos_files.open_generated(%s,%s,%s)',
                                    (names,item,version)).fetchone()
        if generated is None:
            for offset in range(0,size,BLOCK):
                amount=min(BLOCK,size-offset)
                block,=db.execute('SELECT webos_files.read_piece(%s,%s,%s,%s,%s)',(names,item,version,offset,amount)).fetchone()
                if len(block)!=amount: raise ValueError('Incomplete stored file')
                stream.write(block); actual.update(block)
        else:
            if len(generated) != size:
                raise ValueError('Incomplete generated project')
            stream.write(generated)
            actual.update(generated)
        if actual.hexdigest()!=digest: raise ValueError('Stored content differs from its accepted file digest')
        if generated is None and self.native_project_reader is not None:
            model = self.native_project_reader(db, names, item, version)
            if model is not None:
                from .json_wire import emit_json
                stream.seek(0)
                template = stream.read()
                stream.seek(0)
                stream.truncate()
                rendered = hashlib.sha256()
                def write(block):
                    stream.write(block)
                    rendered.update(block)
                emit_json(model, template, write)
                if stream.tell() != size or rendered.hexdigest() != digest:
                    raise ValueError('Reconstructed project differs from its accepted revision')
        return item,version,digest,size

    def read(self, principal, path, *, maximum_bytes=None):
        limit=self.per_user_bytes if maximum_bytes is None else maximum_bytes
        fd,_,digest,revision=self.open_revision_snapshot(principal,path,maximum_bytes=limit)
        with os.fdopen(fd,'rb') as stream:
            return {'bytes':stream.read(),'sha256':digest,'acceptedRevision':revision}

    @_guard_mutation
    def word_count(self, principal, path, previous_sha256, *, phase=lambda name: None):
        self._identity(principal)
        names, operation = _word_count_input(principal.sub, path, previous_sha256)
        legacy = self.state_root/'document-operations.sqlite3'
        if legacy.exists() or legacy.is_symlink():
            raise Conflict('Retained word-count receipts require migration before retrying')
        with self.mutation(principal) as db:
            arguments = (operation, names, previous_sha256)
            result = db.execute('SELECT * FROM webos_files.find_word_report(%s,%s,%s)', arguments).fetchone()
            fresh = result is None
            if fresh:
                with io.BytesIO() as document:
                    item, version, digest, _ = self._copy_revision(db, names, document, min(BLOCK, self.per_user_bytes))
                    if digest != previous_sha256:
                        raise Conflict('Document changed; reload before generating a report')
                    output, report = _word_count_output(names, operation, digest, document.getvalue())
                phase('accepted')
                result = db.execute('SELECT * FROM webos_files.publish_word_report(%s,%s,%s,%s,%s,%s,%s)',
                                    (*arguments, item, version, list(parts(output)), report)).fetchone()
                phase('published')
        if fresh:
            _mark_mutated()
            phase('completed')
            if self.on_project_activity:
                self.on_project_activity(principal)
        destination, digest, size = result
        return {'status': 'completed', 'operation': 'word-count', 'operationId': operation,
                'sourcePath': path, 'sourceSHA256': previous_sha256, 'path': '/'.join(destination),
                'sha256': digest, 'bytes': size}

    def put(self, principal, path, data, *, previous_sha256=None, previous_revision=None, phase=lambda name: None):
        if not isinstance(data,bytes):
            raise Denied('File bytes required')
        return self.put_stream(principal,path,io.BytesIO(data),len(data),hashlib.sha256(data).hexdigest(),
                               previous_sha256=previous_sha256,previous_revision=previous_revision,phase=phase)

    def put_stream(self, principal, path, stream, size, sha256, *, previous_sha256=None, previous_revision=None, phase=lambda name: None):
        names=list(parts(path))
        integer(size,0,min(self.per_user_bytes,MAX_FILE))
        for digest in [sha256]+([] if previous_sha256 is None else [previous_sha256]):
            if not isinstance(digest,str) or not re.fullmatch('[a-f0-9]{64}',digest):
                raise Denied('Exact file digest required')
        committing=False
        try:
            with self.tree(principal) as db:
                op='create' if previous_sha256 is None else 'replace'
                if db.execute('SELECT webos_files.permits(%s)',(op,)).fetchone()!=(True,):
                    raise Denied('Storage operation not permitted')
                # Keep client process memory bounded. Only the schema-checked SQL write publishes bytes.
                db.execute('CREATE TEMP TABLE incoming(part integer PRIMARY KEY, bytes bytea NOT NULL) ON COMMIT DROP')
                with db.cursor().copy('COPY pg_temp.incoming(part,bytes) FROM STDIN (FORMAT BINARY)') as copy:
                    copy.set_types(['int4','bytea'])
                    seen=index=0
                    while seen<size:
                        block=stream.read(min(BLOCK,size-seen))
                        if not isinstance(block,bytes) or not block or len(block)>size-seen:
                            raise Denied('Incomplete file upload')
                        copy.write_row((index,block)); index+=1; seen+=len(block)
                    if stream.read(1): raise Denied('Upload exceeded its declared size')
                phase('staged')
                # Serialize large bytea assembly across writers before evaluating the aggregate.
                db.execute('SELECT pg_advisory_xact_lock(4831,0)')
                if previous_revision is not None and previous_sha256 is None:
                    raise Denied('An accepted revision requires a previous content digest')
                if previous_revision is not None and not self.versioned_writes:
                    db.execute("SELECT webos_files.require_revision(%s,%s,'replace')", (names,previous_revision))
                payload = "(SELECT coalesce(string_agg(bytes,''::bytea ORDER BY part),''::bytea) FROM pg_temp.incoming)"
                generated = False
                if self.generated_projects:
                    item,ordinal,accepted,length,generated,converted = db.execute(
                        f'SELECT * FROM webos_files.accept_transfer(%s,%s,{payload},%s,%s)',
                        (names,previous_sha256,sha256,previous_revision)
                    ).fetchone()
                elif self.versioned_writes:
                    row = db.execute(f'SELECT * FROM webos_files.accept_file(%s,%s,{payload},%s,%s)',
                                     (names,previous_sha256,sha256,previous_revision))
                    item,ordinal,accepted,length = row.fetchone()
                else:
                    row = db.execute(f'SELECT * FROM webos_files.accept_file(%s,%s,{payload},%s)',
                                     (names,previous_sha256,sha256))
                    item,ordinal,accepted,length = row.fetchone()
                if not generated and (accepted,length)!=(sha256,size):
                    raise ValueError('Unconfirmed stored file')
                committing=True
            phase('committed')
        except Exception as exc:
            if committing: raise CommitUncertain('File commit outcome uncertain; check accepted revision') from exc
            raise
        if self.on_project_activity:
            self.on_project_activity(principal)
        receipt = {'bytes':length,'sha256':accepted,'acceptedRevision':f'{item}.{ordinal}'}
        if generated:
            receipt.update(representation='generated',uploadSHA256=sha256,uploadBytes=size)
            if converted:
                receipt['convertedFromOpaque'] = True
        return receipt

    def mkdir(self, principal, path):
        with self.mutation(principal) as db:
            db.execute('SELECT webos_files.make_directory(%s::text[])',(list(parts(path)),))

    def delete(self, principal, path, *, previous_sha256=None, previous_revision=None):
        self._change_location(principal, path, None, previous_sha256, previous_revision)

    def rename(self, principal, source, destination, *, previous_sha256=None, previous_revision=None):
        if not isinstance(previous_sha256,str) or not re.fullmatch('[0-9a-f]{64}',previous_sha256):
            raise Conflict('Exact previous file revision required')
        self._change_location(principal, source, list(parts(destination)), previous_sha256, previous_revision)

    def _change_location(self, principal, path, destination, digest, revision):
        names = list(parts(path))
        with self.mutation(principal) as db:
            if self.versioned_writes:
                db.execute('SELECT webos_files.change_location(%s,%s,%s,%s)', (names,digest,destination,revision))
            else:
                if revision is not None:
                    op = 'delete' if destination is None else 'rename'
                    db.execute('SELECT webos_files.require_revision(%s,%s,%s)', (names,revision,op))
                db.execute('SELECT webos_files.change_location(%s,%s,%s)', (names,digest,destination))
