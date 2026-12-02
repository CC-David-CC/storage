"""Exercise retirement of ordinary Files around actual Records deliveries."""

from contextlib import contextmanager
from hashlib import sha256
import json
from secrets import token_urlsafe
from time import time
from uuid import uuid4

import psycopg


def verify(database, records, pdf, *, phase, migration=None):
    allowed = {
        'baseline': ('webos_qa_retired_legal_case_package01',249),
        'source': ('webos_qa_retired_legal_case_package01',249),
        'packaged': ('webos_qa_retired_ordinary_files_package01',250),
    }
    if phase not in allowed or database!=allowed[phase][0] or bool(migration)!=(phase=='source'):
        raise ValueError('Use the isolated ordinary Files retirement database')
    checks = []
    with psycopg.connect(dbname=database) as db:
        sql = db.execute
        sql("SET LOCAL statement_timeout='35s'")

        def one(command,*params):
            return sql(command,params).fetchone()[0]

        def check(label,condition):
            assert condition, label
            checks.append(label)

        @contextmanager
        def scoped(role):
            assert role in ('webos_live_files','webos_live_renewal','webos_live_migrator')
            with db.transaction():
                sql('SET LOCAL ROLE '+role)
                assert sql('SELECT rolsuper,rolbypassrls FROM pg_roles WHERE rolname=current_user').fetchone()==(False,False)
                yield
                sql('RESET ROLE')

        def denied(label,state,action):
            try:
                with db.transaction():
                    action()
            except psycopg.Error as exc:
                assert exc.sqlstate==state,(label,exc)
            else:
                raise AssertionError(label)
            checks.append(label)

        assert one('SELECT count(*) FROM webos_release.migration')==allowed[phase][1]
        if migration:
            with scoped('webos_live_migrator'):
                sql(migration)

        epochs = sql('SELECT t.epoch::text,a.epoch::text FROM webos_files.tree_authority t '
                     'CROSS JOIN webos_files.admission_authority a').fetchone()

        def account():
            subject, sid = 'user:'+str(uuid4()), str(uuid4())
            x, y = token_urlsafe(32), token_urlsafe(32)
            sql('INSERT INTO webos_identity.account(subject,username,password_hash,created) VALUES(%s,%s,%s,1)',
                (subject,'qaopaque'+uuid4().hex[:12],'synthetic-unusable-hash'))
            sql('INSERT INTO webos_identity.registered_session VALUES(%s,%s,%s,0,%s,%s,%s)',
                (token_urlsafe(32),sid,subject,int(time())+1800,x,y))
            return subject,sid,x,y,*epochs

        @contextmanager
        def signed(actor,*,ready=True):
            with scoped('webos_live_files'):
                keys = ('subject','session','key_x','key_y','tree_epoch','admission_epoch')
                for name,value in zip(keys,actor,strict=True):
                    one('SELECT set_config(%s,%s,true)','webos_files.'+name,value)
                if ready and one('SELECT webos_files.open_home()')=='pending':
                    one("SELECT webos_files.finish_tree_home(ARRAY['Documents'])")
                yield

        def token(row):
            return f'{row[0]}.{row[1]}'

        def put(path,body,prior=None):
            return sql('SELECT * FROM webos_files.accept_transfer(%s,%s,%s,%s,%s)',
                       (path,prior[2] if prior else None,body,sha256(body).hexdigest(),token(prior) if prior else None)).fetchone()

        def read(path,row):
            return one('SELECT webos_files.read_piece(%s,%s,%s,0,%s)',path,*row[:2],row[3])

        def accept(offer):
            return one('SELECT webos_records.receive_documents(%s,%s,%s)',offer['id'],offer['manifestSHA256'],['Documents'])

        def acknowledge(offer,book):
            return one('SELECT webos_records.acknowledge_documents(%s,%s,%s,%s)',
                       offer['id'],offer['manifestSHA256'],['Review.records'],token(book))

        def versions(row):
            return sql('SELECT ordinal,digest FROM webos_files.revision WHERE (subject,id)=(%s,%s) ORDER BY ordinal',
                       (sender[0],row[0])).fetchall()

        def has_blob(row):
            return one('SELECT EXISTS(SELECT FROM webos_files.content WHERE digest=%s)',row[2])

        def sweep():
            with scoped('webos_live_renewal'):
                return one('SELECT webos_credit.purge_retired_files(%s)',sender[0])

        sender,recipient,unrelated = (account() for _ in range(3))
        tag = uuid4().hex.encode()
        csv = b'work,amount\n'+tag+b',12500\n'
        private_overlap = b'work,note\n'+tag+b',unsent\n'
        csv_path = ['Documents','Approved.csv']
        pdf_path = ['Documents','Agreement.pdf']
        source_book = ['Source.records']
        with signed(sender):
            book = put(source_book,records)
            old_csv = put(csv_path, b'work,note\n'+tag+b',draft\n')
            approved_csv = put(csv_path,csv,old_csv)
            early_pdf = put(pdf_path,pdf+b'\n% preparation '+tag)
            approved_pdf = put(pdf_path,pdf,early_pdf)
            assert not any(file[4] for file in (old_csv,approved_csv,early_pdf,approved_pdf))

            def issue(path,row,label):
                return one('SELECT webos_records.issue_documents(%s,%s,%s,%s,%s,%s::jsonb)',
                           uuid4(),recipient[0],label,source_book,token(book),json.dumps([{'path':path,'revision':token(row)}]))

            csv_offer = issue(csv_path,approved_csv,'Approved figures')
            pdf_offer = issue(pdf_path,approved_pdf,'Original PDF')
            late_csv = put(csv_path,private_overlap,approved_csv)
            late_pdf = put(pdf_path,pdf+b'\n% unsent changes '+tag,approved_pdf)
            denied('Files runtime cannot execute retirement cleanup','42501',lambda:one(
                'SELECT webos_credit.purge_retired_files(%s)',sender[0]))

        with signed(recipient):
            peer = put(['Documents','Independent.csv'],private_overlap)
            review = put(['Review.records'],records)
            delivered_csv = accept(csv_offer)
            confirmed_csv = acknowledge(csv_offer,review)
            check('The recipient accepts and acknowledges the exact earlier CSV',
                  delivered_csv['acceptedFiles'][0]['sha256']==approved_csv[2]
                  and confirmed_csv['confirmedAt'] is not None and confirmed_csv['reviewRevision']==token(review))
        with signed(unrelated):
            denied('An unrelated registered account cannot accept a known PDF offer','42501',lambda:accept(pdf_offer))

        sql('CREATE SCHEMA retirement_ordinary_fixture')
        sql('CREATE TABLE retirement_ordinary_fixture.hold (subject text,id uuid,ordinal bigint, '
            'FOREIGN KEY(subject,id,ordinal) REFERENCES webos_files.revision)')
        sql('INSERT INTO retirement_ordinary_fixture.hold VALUES(%s,%s,%s)',(sender[0],*old_csv[:2]))
        one('SELECT webos_credit.finish_signup(%s)',sender[0])
        charge = str(uuid4())
        one("SELECT webos_ledger.reserve_charge(%s,%s,9801,'Synthetic prior service')",charge,sender[0])
        one("SELECT webos_ledger.finish_charge(%s,%s,'posted')",charge,sender[0])
        due = one('UPDATE webos_credit.account_lifetime SET paid_through=floor(extract(epoch FROM clock_timestamp()))-60 '
                  'WHERE subject=%s RETURNING paid_through',sender[0])
        with scoped('webos_live_renewal'):
            check('The restricted renewal role retires the exhausted sender',one(
                'SELECT webos_credit.process_due(%s,%s)',sender[0],due)=='retiring')
        result = sweep()
        check('A pending PDF delivery retains the original bytes',one(
            'SELECT webos_files.revision_bytes(%s,%s,%s)',sender[0],*approved_pdf[:2])==pdf)
        if phase=='baseline':
            check('The preceding sweep leaves private earlier and later revisions behind',
                  result['deferred']==0 and versions(approved_pdf)==[(r[1],r[2]) for r in (early_pdf,approved_pdf,late_pdf)]
                  and has_blob(early_pdf) and has_blob(late_pdf))
        else:
            check('A foreign key defers the entire affected file only',result['deferred']==1
                  and versions(approved_csv)==[(r[1],r[2]) for r in (old_csv,approved_csv,late_csv)]
                  and has_blob(old_csv))
            check('Private earlier and later PDF revisions and unique bytes are removed',
                  versions(approved_pdf)==[(approved_pdf[1],approved_pdf[2])]
                  and not has_blob(early_pdf) and not has_blob(late_pdf))
            sql('DELETE FROM retirement_ordinary_fixture.hold')
            finished = sweep()
            check('Retry prunes the CSV once the independent reference is cleared',finished['deferred']==0
                  and versions(approved_csv)==[(approved_csv[1],approved_csv[2])] and not has_blob(old_csv))
            check('The retired owner has no remaining named file or directory entries',not one(
                'SELECT EXISTS(SELECT FROM webos_files.location WHERE subject=%s)',sender[0]))
            check('A further retry removes no more bytes and reports no deferred file',
                  sweep()==dict(removed=0,directories=0,content=0,preserved=3,deferred=0))
        check('A still-active owner keeps the deduplicated byte object',has_blob(late_csv))

        with signed(sender,ready=False):
            denied('The retired session cannot recover the sender’s Files','42501',lambda:one(
                'SELECT webos_files.open_home()'))
        with signed(unrelated):
            denied('An unrelated user still cannot receive the archived PDF','42501',lambda:accept(pdf_offer))
        with signed(recipient):
            check('The acknowledged CSV receipt is unchanged on replay',accept(csv_offer)==confirmed_csv
                  and acknowledge(csv_offer,review)==confirmed_csv)
            entry = sql('SELECT * FROM webos_files.file_info(%s)',(csv_path,)).fetchone()
            check('The recipient can reopen the CSV at its acknowledged checksum',read(csv_path,entry)==csv
                  and entry[2]==approved_csv[2] and token(entry)==confirmed_csv['acceptedFiles'][0]['acceptedRevision'])
            check('Deduplicated private bytes remain only where the active user owns a copy',
                  read(['Documents','Independent.csv'],peer)==private_overlap)
            delivered_pdf = accept(pdf_offer)
            entry = sql('SELECT * FROM webos_files.file_info(%s)',(pdf_path,)).fetchone()
            check('A pending PDF offer can be accepted and acknowledged after retirement',read(pdf_path,entry)==pdf
                  and delivered_pdf['acceptedFiles'][0]['sha256']==approved_pdf[2]
                  and acknowledge(pdf_offer,review)['reviewRevision']==token(review))
        sql('SET CONSTRAINTS ALL IMMEDIATE')
        db.rollback()
    print(json.dumps(dict(phase=phase,count=len(checks),checks=checks)))
