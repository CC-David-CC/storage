"""Exercise generated codecs in a rollback-only transaction on a disposable release clone."""
from contextlib import contextmanager, nullcontext
from hashlib import sha256
import json
import secrets
import sys
import time
import tempfile
from pathlib import Path
from uuid import uuid4

import psycopg

from webos_storage.postgres_tree import PostgresTreeStore


def verify(database):
    if not database.startswith('webos_qa_'):
        raise ValueError('A disposable WebOS database is required')
    checks = []

    def check(label, result):
        assert result, label
        checks.append(label)

    with psycopg.connect(dbname=database) as db:
        query = db.execute
        query('SET LOCAL ROLE webos_live_migrator')
        # The real Files role has no SQL access to this codec or its table.
        # A reading remains in force until the next revision that changes it.
        query("""
            CREATE SCHEMA qa_readings;
            CREATE TABLE qa_readings.reading (
                owner_id text, item uuid, edition bigint, vehicle text, miles integer NOT NULL CHECK (miles >= 0),
                PRIMARY KEY(owner_id,item,vehicle,edition),
                FOREIGN KEY (owner_id,item,edition) REFERENCES webos_files.revision DEFERRABLE INITIALLY DEFERRED
            );
            CREATE FUNCTION qa_readings.save(who text,target uuid,rev bigint,doc jsonb) RETURNS void
            LANGUAGE SQL SET search_path=pg_catalog AS $$
                INSERT INTO qa_readings.reading SELECT who,target,rev,src.key,src.value::integer
                FROM jsonb_each_text(doc) AS src WHERE src.value::integer IS DISTINCT FROM (
                    SELECT r.miles FROM qa_readings.reading r
                    WHERE (r.owner_id,r.item,r.vehicle)=(who,target,src.key)
                    ORDER BY edition DESC LIMIT 1)
            $$;
            CREATE FUNCTION qa_readings.render(who text,target uuid,rev bigint) RETURNS jsonb
            LANGUAGE SQL STABLE SET search_path=pg_catalog AS $$
                SELECT coalesce(jsonb_object_agg(vehicle,miles),'{}') FROM (
                    SELECT DISTINCT ON (vehicle) vehicle,miles FROM qa_readings.reading
                    WHERE (owner_id,item)=(who,target) AND edition<=rev ORDER BY vehicle,edition DESC
                ) readings
            $$;
            CREATE FUNCTION qa_readings.offer(recipient text,files jsonb,book text[],edition text) RETURNS jsonb LANGUAGE SQL
            SECURITY DEFINER SET search_path=pg_catalog AS $$
                SELECT webos_exchange.issue('qa-readings',gen_random_uuid(),recipient,'Mileage handoff',book,edition,files)
            $$;
            CREATE FUNCTION qa_readings.receive(offer uuid,checksum text) RETURNS jsonb LANGUAGE SQL
            SECURITY DEFINER SET search_path=pg_catalog AS $$
                SELECT webos_exchange.receive('qa-readings',offer,checksum,ARRAY['Documents'])
            $$;
            CREATE FUNCTION qa_readings.prepare(doc jsonb) RETURNS jsonb LANGUAGE plpgsql
            IMMUTABLE SET search_path=pg_catalog AS $$
            BEGIN
                IF NOT doc?'legacy' THEN RETURN doc; END IF;
                IF doc->'legacy' IS DISTINCT FROM doc->'readings' THEN
                    RAISE EXCEPTION 'Legacy copies disagree' USING ERRCODE='22023';
                END IF;
                RETURN doc->'readings';
            END;
            $$;
            CREATE FUNCTION qa_readings.require_reader(who text) RETURNS void LANGUAGE plpgsql
            SET search_path=pg_catalog AS $$
            BEGIN
                IF current_setting('qa_readings.blocked_subject',true)=who THEN
                    RAISE EXCEPTION 'Reading access revoked' USING ERRCODE='42501';
                END IF;
            END;
            $$;
            REVOKE ALL ON ALL FUNCTIONS IN SCHEMA qa_readings FROM PUBLIC;
            GRANT USAGE ON SCHEMA qa_readings TO webos_live_files;
            GRANT EXECUTE ON FUNCTION qa_readings.offer(text,jsonb,text[],text),qa_readings.receive(uuid,text) TO webos_live_files;
            INSERT INTO webos_files.project_codec VALUES('qa-readings/1','qa-readings','qa_readings','save','render');
            INSERT INTO webos_files.project_codec VALUES('qa-readings/2','qa-readings','qa_readings','save','render','prepare');
            INSERT INTO webos_files.project_extension VALUES('.qareadings','qa-readings/1');
            INSERT INTO webos_files.project_extension VALUES('.qanormalized','qa-readings/2');
            CREATE VIEW qa_readings.editions AS SELECT subject AS owner_subject,id AS item,ordinal,'qa-log'::text AS document_key
                FROM webos_files.revision WHERE codec='qa-readings/1';
            INSERT INTO webos_teams.document_format VALUES('qa-readings','.qareadings','qa_readings.editions'::regclass);
            INSERT INTO webos_teams.command VALUES ('qa-readings','qa-readings.read-project'),('qa-readings','qa-readings.edit-project')
        """)
        query('RESET ROLE')
        epochs = query('SELECT t.epoch::text,a.epoch::text FROM webos_files.tree_authority t CROSS JOIN webos_files.admission_authority a').fetchone()

        def principal(enroll=True):
            who, sid = 'user:'+str(uuid4()), str(uuid4())
            x, y = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
            query('INSERT INTO webos_identity.account(subject,username,password_hash,created) VALUES(%s,%s,%s,1)',
                  (who, 'qaread'+uuid4().hex[:12], 'unusable'))
            query('INSERT INTO webos_identity.registered_session VALUES(%s,%s,%s,0,%s,%s,%s)',
                  (secrets.token_urlsafe(32), sid, who, int(time.time())+600, x, y))
            query('INSERT INTO webos_teams.enrolled VALUES(%s)',(who,))
            if enroll:
                query("INSERT INTO webos_files.app_preview VALUES('qa-readings',%s)", (who,))
            return who, sid, x, y, *epochs

        @contextmanager
        def session(credentials):
            with db.transaction():
                query('SET LOCAL ROLE webos_live_files')
                assert query('SELECT rolsuper,rolbypassrls FROM pg_roles WHERE rolname=current_user').fetchone() == (False,False)
                for key, value in zip(('subject','session','key_x','key_y','tree_epoch','admission_epoch'), credentials, strict=True):
                    query('SELECT set_config(%s,%s,true)', ('webos_files.'+key,value))
                if query('SELECT webos_files.open_home()').fetchone() == ('pending',):
                    query("SELECT webos_files.finish_tree_home(ARRAY['Documents'])")
                yield
                query('RESET ROLE')

        def refused(label, code, operation):
            try:
                with db.transaction():
                    operation()
            except psycopg.Error as exc:
                assert exc.sqlstate == code, (label,exc.sqlstate,str(exc))
                checks.append(label)
            else:
                raise AssertionError(label)

        name = 'Mileage.qareadings'
        def save(body, previous=None, path=name, checksum=None):
            expected = None if previous is None else previous[2]
            token = None if previous is None else f'{previous[0]}.{previous[1]}'
            return query('SELECT * FROM webos_files.accept_transfer(%s,%s,%s,%s,%s)',
                         ([path], expected, body, checksum or sha256(body).hexdigest(), token)).fetchone()

        def open_file(row, path=name):
            return query('SELECT webos_files.open_generated(%s,%s,%s)', ([path],*row[:2])).fetchone()[0]

        owner, second, ordinary = principal(), principal(), principal(False)
        first = b'{\n  "Bee Truck 1": 12480,\n  "Van": 1200\n}\n'
        changed = b'{"Van":1200,"Bee Truck 1":12504}'
        original = b'%PDF-1.4\n% fictional signed lease\r\n\x00\xff\n%%EOF\n'
        with session(owner):
            old = save(first)
            raw = open_file(old)
            check('Generated receipt identifies accepted bytes and a distinct verified upload', old[1:]==(1,sha256(raw).hexdigest(),len(raw),True,False) and first!=raw and json.loads(first)==json.loads(raw))
            check('Canonical read through range API', query('SELECT webos_files.read_piece(%s,%s,%s,2,7)',([name],*old[:2])).fetchone()==(raw[2:9],))
            check('Formatting-only edit reuses the accepted revision', save(raw,old)==old and save(first,old)==old)
            normalized_name = 'Legacy.qanormalized'
            legacy = b'{"legacy":{"Van":1200},"readings":{"Van":1200}}'
            normalized = save(legacy,path=normalized_name)
            normalized_bytes = open_file(normalized,normalized_name)
            check('Opt-in codec saves the verified canonical facts of a redundant legacy upload',
                  normalized[2:4]==(sha256(normalized_bytes).hexdigest(),len(normalized_bytes))
                  and json.loads(normalized_bytes)=={'Van':1200})
            check('A canonical save after import reuses the edition',save(normalized_bytes,normalized,normalized_name)==normalized)
            refused('Legacy copies of the same fact must agree','22023',lambda:save(
                b'{"legacy":{"Van":12},"readings":{"Van":13}}',normalized,normalized_name))
            refused('A normalizer cannot accept a reconstruction that lost a reading','22023',lambda:save(
                b'{"legacy":{"Truck":17},"readings":{"Truck":17}}',normalized,normalized_name))
            refused('Upload digest is checked before codec normalization','22023',lambda:save(
                legacy,normalized,normalized_name,checksum=normalized[2]))
            check('Failed canonical saves preserve the current project',open_file(normalized,normalized_name)==normalized_bytes)
            token=f'{old[0]}.{old[1]}'
            payload=json.dumps([{'path':[name],'revision':token}])
            offer, = query('SELECT qa_readings.offer(%s,%s::jsonb,%s,%s)',(second[0],payload,[name],token)).fetchone()
            now = save(changed,old)
            new_raw = open_file(now)
            check('Changed reading advances the same file and agrees with export', now[:2]==(old[0],2) and json.loads(new_raw)==json.loads(changed))
            check('Generated byte size appears in My files', (name,False,len(new_raw)) in query("SELECT * FROM webos_files.list_directory('{}')").fetchall())
            refused('Stale save preserves newer facts','WF409',lambda:save(first,old))
            refused('Submitting another transfer checksum fails','22023',lambda:save(first,now,checksum='0'*64))
            refused('Duplicate project keys fail before normalization','22023',lambda:save(b'{"Van":1,"Van":2}',now))
            refused('Incomplete domain writer rolls back a lossy export','22023',lambda:save(b'{"Bee Truck 1":3}',now))
            check('Rejected edits preserve current bytes and token', open_file(now)==new_raw)
            copied = save(first,path='Draft.qareadings')
            check('Save As has its own ID and preserves the old draft', copied[0]!=old[0] and open_file(copied,'Draft.qareadings')==raw)
            pdf = save(original,path='Signed.pdf')
            check('Ordinary signed bytes retain their exact digest and length', pdf[2:]==(sha256(original).hexdigest(),len(original),False,False) and open_file(pdf,'Signed.pdf') is None and query('SELECT webos_files.read_piece(%s,%s,%s,0,%s)',(['Signed.pdf'],*pdf[:2],len(original))).fetchone()==(original,))
            refused('Unscoped raw project history denied','42501',lambda:query('SELECT webos_files.revision_bytes(%s,%s,1)',(owner[0],old[0])))
            refused('Runtime cannot register a codec','42501',lambda:query('DELETE FROM webos_files.project_codec'))
            refused('Runtime cannot query the business rows directly','42501',lambda:query('TABLE qa_readings.reading'))
            # Use the real gateway store inside the ordinary, authenticated Files transaction.
            # Only startup/home binding is supplied by the fixture.
            with tempfile.TemporaryDirectory() as scratch:
                store=object.__new__(PostgresTreeStore)
                store.state_root=Path(scratch)
                store.per_user_bytes=134217728
                store.versioned_writes=store.generated_projects=True
                store.tree=lambda actor:nullcontext(db)
                transfer=store.put(None,'Gateway.qareadings',first)
                opened=store.read(None,'Gateway.qareadings')
                check('Gateway confirms both generated and submitted sizes and hashes',
                      transfer=={'representation':'generated','uploadBytes':len(first),'uploadSHA256':sha256(first).hexdigest(),
                                 'sha256':old[2],'bytes':len(raw),'acceptedRevision':opened['acceptedRevision']} and opened['bytes']==raw)
                check('Gateway still opens the signed PDF as exact binary',store.read(None,'Signed.pdf')['bytes']==original)
            # A former opaque project can already contain its canonical bytes.
            prior=save(b'{"Van": 300}',path='Older.txt')
            query('SELECT webos_files.change_location(%s,%s,%s,%s)',(['Older.txt'],prior[2],['Older.qareadings'],f'{prior[0]}.1'))
            refused('Conversion requires the selected opaque revision token','WF409',lambda:query(
                'SELECT * FROM webos_files.accept_transfer(%s,%s,%s,%s,NULL)',(['Older.qareadings'],prior[2],b'{"Van": 300}',prior[2])))
            promoted=save(b'{"Van": 300}',prior,'Older.qareadings')
            check('Conversion of an opaque revision can advance the token with identical bytes',
                  promoted[:4]==(prior[0],2,prior[2],prior[3]) and promoted[4:]==(True,True))
            check('Retry of a previously converted project signals an ordinary no-op',save(b'{"Van": 300}',promoted,'Older.qareadings')[4:]==(True,False))
        with db.transaction(force_rollback=True):
            query("UPDATE webos_files.project_codec SET read_guard='require_reader' WHERE codec='qa-readings/1'")
            query("SELECT set_config('qa_readings.blocked_subject',%s,true)",(owner[0],))
            with session(owner):
                refused('App read guard rejects a generated open while the preview is still granted','42501',lambda:open_file(now))
                refused('Generated range reads enforce the same guard','42501',lambda:query(
                    'SELECT webos_files.read_piece(%s,%s,%s,0,1)',([name],*now[:2])))
                check('Codecs with no read guard remain readable',open_file(normalized,normalized_name)==normalized_bytes)
            check('Archive verification still reconstructs the exact protected revision',query(
                'SELECT webos_files.revision_bytes(%s,%s,%s)',(owner[0],*now[:2])).fetchone()==(new_raw,))
        team = uuid4()
        with session(owner):
            query('SELECT webos_teams.create_business(%s,%s)',(team,'Fictional dispatch office'))
            query('SELECT webos_teams.set_worker(%s,%s,true)',(team,second[0]))
            project, = query("SELECT webos_teams.share_document('qa-readings',%s,%s,%s,%s,'edit')",
                             (team,[name],f'{now[0]}.{now[1]}',second[0])).fetchone()
        with session(second):
            local='Depot copy.qareadings'
            nonce=uuid4()
            def take():
                return query("SELECT webos_teams.take_document('qa-readings',%s,%s,%s,%s)",(team,project,local,nonce)).fetchone()[0]
            assigned=take()
            local_rev=query('SELECT * FROM webos_files.file_info(%s)',([local],)).fetchone()
            check('Assigned worker takes a generated project through existing team grants',
                  assigned==local_rev[0] and open_file(local_rev,local)==new_raw and take()==assigned)
            edit=save(b'{"Van":1200,"Bee Truck 1":12516}',local_rev,path=local)
            accepted,=query("SELECT webos_teams.submit_document('qa-readings',%s,%s,%s,%s,%s)",
                (team,project,[local],f'{edit[0]}.{edit[1]}',f'{now[0]}.{now[1]}')).fetchone()
        with session(owner):
            shared=query('SELECT * FROM webos_files.file_info(%s)',([name],)).fetchone()
            check('Manager reopens the worker’s changed reading under the owner project',
                  accepted==f'{now[0]}.3' and json.loads(open_file(shared))['Bee Truck 1']==12516)
            query('SELECT webos_teams.set_worker(%s,%s,false)',(team,second[0]))
        with session(second):
            refused('Removing membership denies a repeated working-copy command','42501',take)
        check('Generated team submission records the worker as actor without storing the project bytes',
              query('SELECT actor,opaque_digest FROM webos_files.revision WHERE (subject,id,ordinal)=(%s,%s,3)',(owner[0],now[0])).fetchone()==(second[0],None))
        with session(ordinary):
            refused('Only the addressed recipient can accept the selected edition','42501',
                    lambda:query('SELECT qa_readings.receive(%s,%s)',(offer['id'],offer['manifestSHA256'])))
        with session(second):
            delivery,=query('SELECT qa_readings.receive(%s,%s)',(offer['id'],offer['manifestSHA256'])).fetchone()
            delivered=delivery['acceptedFiles'][0]
            did,edition=delivered['acceptedRevision'].split('.')
            sent,=query('SELECT webos_files.open_generated(%s,%s,%s)',(['Documents',name],did,int(edition))).fetchone()
            check('Addressed copy regenerates the selected older edition after the sender edits it',
                  sent==raw and delivered['sha256']==old[2])
            check('Retry returns the same addressed copy',query('SELECT qa_readings.receive(%s,%s)',(offer['id'],offer['manifestSHA256'])).fetchone()[0]==delivery)
            theirs=save(b'{"Van":17}')
            check('A second account owns a separate project at the same path', theirs[0]!=old[0] and json.loads(open_file(theirs))=={'Van':17})
            refused('Known file ID cannot open another owner’s project','WF409',lambda:open_file(now))
        with session(ordinary):
            refused('Unenrolled account cannot import a generated project','42501',lambda:save(first))
        query("DELETE FROM webos_files.app_preview WHERE (app,subject)=('qa-readings',%s)",(owner[0],))
        with session(owner):
            refused('Revocation stops open for the previously entitled owner','42501',lambda:open_file(shared))
            refused('Revocation also stops an otherwise identical write','42501',lambda:save(changed,shared))
        check('Previous edition can still be generated after later changes',
              query('SELECT webos_files.revision_bytes(%s,%s,1)',(owner[0],old[0])).fetchone()==(raw,))
        check('Only the changed business fact was added in edition two',
              query('SELECT vehicle,miles FROM qa_readings.reading WHERE item=%s AND edition=2',(old[0],)).fetchall()==[('Bee Truck 1',12504)])
        check('No serialized upload or export is stored for either edition',
              query('SELECT count(*) FROM webos_files.content WHERE digest=ANY(%s)',([sha256(b).hexdigest() for b in
                    (first,raw,changed,new_raw,legacy,normalized_bytes)],)).fetchone()==(0,))
        check('Original bytes are present exactly once',query('SELECT count(*) FROM webos_files.content WHERE bytes=%s',(original,)).fetchone()==(1,))
        reference, = query('SELECT webos_exchange.reference(%s,%s,1)',(owner[0],old[0])).fetchone()
        check('Exchange sees the old edition’s canonical size after a later edit',
              query('SELECT digest,size FROM webos_exchange.revision_info WHERE revision=%s',(reference,)).fetchone()==(old[2],len(raw)))
        query('SET CONSTRAINTS ALL IMMEDIATE')
        db.rollback()
    return checks


if __name__ == '__main__':
    print(json.dumps(verify(sys.argv[1]),indent=2))
