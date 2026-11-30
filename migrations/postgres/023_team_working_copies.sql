BEGIN;

-- An opting-in app supplies a view of its validated native editions. The four
-- columns are owner_subject, item, ordinal and document_key. Only the migration
-- owner can register a view. The runtime cannot supply a relation or SQL text.
CREATE TABLE webos_teams.document_format (
    kind text PRIMARY KEY, extension text NOT NULL UNIQUE CHECK(extension ~ '^[.][a-z0-9]+$'),
    editions regclass UNIQUE NOT NULL
);
CREATE TABLE webos_teams.shared_document (
    business uuid,project uuid,document_key text NOT NULL,
    PRIMARY KEY(business,project),FOREIGN KEY(business,project) REFERENCES webos_teams.project ON DELETE CASCADE
);
CREATE TABLE webos_teams.working_copy (
    worker text,item uuid,business uuid NOT NULL,project uuid NOT NULL,base_ordinal bigint NOT NULL CHECK(base_ordinal>0),
    request_id uuid NOT NULL,original_name text NOT NULL,
    PRIMARY KEY(worker,item),UNIQUE(worker,request_id),FOREIGN KEY(worker,item) REFERENCES webos_files.item,
    FOREIGN KEY(business,project) REFERENCES webos_teams.shared_document ON DELETE CASCADE
);
CREATE TABLE webos_teams.submission (
    proposed bigint REFERENCES webos_exchange.file_revision,base bigint REFERENCES webos_exchange.file_revision,
    accepted bigint NOT NULL REFERENCES webos_exchange.file_revision,PRIMARY KEY(proposed,base)
);
CREATE UNIQUE INDEX team_changed_edition ON webos_teams.submission(accepted) WHERE accepted<>base;
ALTER TABLE webos_teams.document_format ENABLE ROW LEVEL SECURITY;
ALTER TABLE webos_teams.shared_document ENABLE ROW LEVEL SECURITY;
ALTER TABLE webos_teams.working_copy ENABLE ROW LEVEL SECURITY;
ALTER TABLE webos_teams.submission ENABLE ROW LEVEL SECURITY;

-- The native writer checks the decision in its INSERT trigger. Defer only
-- this reference so both the decision and its resulting revision commit together.
ALTER TABLE webos_exchange.file_revision ALTER CONSTRAINT file_revision_owner_subject_item_ordinal_fkey DEFERRABLE;
CREATE FUNCTION webos_teams.document_actor(app text,op text) RETURNS text
LANGUAGE plpgsql SET search_path=pg_catalog AS $$
DECLARE who text:=webos_teams.actor(op);
BEGIN
    IF NOT EXISTS(SELECT FROM webos_teams.document_format WHERE kind=app) OR NOT webos_files.preview_available(app) THEN
        RAISE EXCEPTION 'Shared projects unavailable' USING ERRCODE='42501'; END IF;
    RETURN who;
END;
$$;
CREATE FUNCTION webos_teams.native_key(app text,who text,file_id uuid,edition bigint) RETURNS text
LANGUAGE plpgsql STABLE SET search_path=pg_catalog AS $$
DECLARE relation regclass; key text;
BEGIN
    SELECT editions INTO STRICT relation FROM webos_teams.document_format WHERE kind=app;
    EXECUTE format('SELECT document_key FROM %s WHERE owner_subject=$1 AND item=$2 AND ordinal=$3',relation)
        INTO key USING who,file_id,edition;
    RETURN key;
END;
$$;
CREATE FUNCTION webos_teams.share_document(app text,team uuid,names text[],expected text,worker_id text,permission text) RETURNS uuid
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE who text:=webos_teams.document_actor(app,'replace'); file record; target uuid; key text;
BEGIN
    IF permission IS NULL OR permission NOT IN ('read','edit','none') THEN RAISE EXCEPTION 'Invalid project permission' USING ERRCODE='22023'; END IF;
    PERFORM pg_advisory_xact_lock(4831,0);
    PERFORM webos_teams.manager(team);
    SELECT * INTO STRICT file FROM webos_files.file_info(names);
    IF expected IS DISTINCT FROM file.id::text||'.'||file.ordinal::text THEN RAISE EXCEPTION 'Project changed' USING ERRCODE='WF409'; END IF;
    IF permission='none' THEN
        SELECT project INTO target FROM webos_teams.project WHERE (business,owner_subject,item,kind)=(team,who,file.id,app);
        DELETE FROM webos_teams.project_grant g WHERE (g.business,g.project,g.subject)=(team,target,worker_id)
            AND g.command IN (app||'.read-project',app||'.edit-project');
        RETURN target;
    END IF;
    key:=webos_teams.native_key(app,who,file.id,file.ordinal);
    IF key IS NULL THEN RAISE EXCEPTION 'Saved native project required' USING ERRCODE='22023'; END IF;
    PERFORM FROM webos_identity.account a JOIN webos_files.app_preview v USING(subject) JOIN webos_teams.enrolled e USING(subject)
        WHERE a.subject=worker_id AND v.app=share_document.app AND NOT a.disabled FOR SHARE OF a,v,e;
    IF NOT FOUND THEN RAISE EXCEPTION 'Worker unavailable' USING ERRCODE='42501'; END IF;
    target:=webos_teams.bind_project(team,names,expected,app);
    INSERT INTO webos_teams.shared_document VALUES(team,target,key) ON CONFLICT DO NOTHING;
    IF NOT EXISTS(SELECT FROM webos_teams.shared_document s WHERE (s.business,s.project,s.document_key)=(team,target,key)) THEN
        RAISE EXCEPTION 'File now contains a different project' USING ERRCODE='WF409'; END IF;
    PERFORM webos_teams.set_grant(team,target,worker_id,app||'.read-project',true);
    PERFORM webos_teams.set_grant(team,target,worker_id,app||'.edit-project',permission='edit');
    RETURN target;
END;
$$;
CREATE VIEW webos_teams.document_location AS
SELECT p.business,p.project,p.owner_subject,p.item,p.kind,e.name,e.ordinal,e.digest,e.size,s.document_key
FROM webos_teams.shared_document s JOIN webos_teams.project p USING(business,project)
JOIN webos_files.current_entry e ON (e.subject,e.id)=(p.owner_subject,p.item)
JOIN webos_files.app_preview v ON (v.subject,v.app)=(p.owner_subject,p.kind)
JOIN webos_identity.account a ON a.subject=p.owner_subject AND NOT a.disabled
JOIN webos_teams.enrolled en ON en.subject=p.owner_subject
JOIN webos_teams.member m ON (m.business,m.subject,m.role)=(p.business,p.owner_subject,'manager')
JOIN webos_files.home h ON h.subject=p.owner_subject AND h.enabled AND h.state='ready'
JOIN webos_files.home_permission hp ON hp.subject=h.subject AND hp.operation='read' AND hp.allowed;
CREATE FUNCTION webos_teams.assigned_document(app text,team uuid,target uuid,op text) RETURNS webos_teams.document_location
LANGUAGE plpgsql SET search_path=pg_catalog AS $$
DECLARE assignment webos_teams.project; f webos_teams.document_location;
BEGIN
    PERFORM webos_teams.document_actor(app,op);
    assignment:=webos_teams.assigned_project(team,target,app,app||'.read-project','read');
    IF op='replace' THEN PERFORM webos_teams.assigned_project(team,target,app,app||'.edit-project',op); END IF;
    PERFORM FROM webos_files.app_preview p WHERE (p.subject,p.app)=(assignment.owner_subject,assigned_document.app) FOR SHARE;
    IF NOT FOUND THEN RAISE EXCEPTION 'Shared project unavailable' USING ERRCODE='42501'; END IF;
    SELECT * INTO f FROM webos_teams.document_location l WHERE (l.business,l.project)=(team,target);
    IF NOT FOUND OR f.document_key IS DISTINCT FROM webos_teams.native_key(app,f.owner_subject,f.item,f.ordinal) THEN
        RAISE EXCEPTION 'Shared project unavailable' USING ERRCODE='42501'; END IF;
    RETURN f;
END;
$$;
CREATE FUNCTION webos_teams.documents(app text) RETURNS TABLE(business uuid,project uuid,name text,permission text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE who text:=webos_teams.document_actor(app,'read');
BEGIN
    RETURN QUERY SELECT f.business,f.project,f.name,
        CASE WHEN EXISTS(SELECT FROM webos_teams.project_grant e WHERE (e.business,e.project,e.subject,e.command)=
            (f.business,f.project,who,app||'.edit-project')) THEN 'edit' ELSE 'read' END
        FROM webos_teams.document_location f JOIN webos_teams.project_grant g USING(business,project)
        WHERE f.kind=app AND g.subject=who AND g.command=app||'.read-project'
        AND webos_teams.native_key(app,f.owner_subject,f.item,f.ordinal)=f.document_key ORDER BY f.name,f.project;
END;
$$;
CREATE FUNCTION webos_teams.document_grants(app text,team uuid,names text[]) RETURNS TABLE(worker text,permission text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE who text:=webos_teams.document_actor(app,'read'); f record;
BEGIN
    PERFORM webos_teams.manager(team);
    SELECT * INTO STRICT f FROM webos_files.file_info(names);
    RETURN QUERY SELECT g.subject,CASE WHEN bool_or(g.command=app||'.edit-project') THEN 'edit' ELSE 'read' END
        FROM webos_teams.project p JOIN webos_teams.project_grant g USING(business,project)
        WHERE (p.business,p.owner_subject,p.item,p.kind)=(team,who,f.id,app)
        AND g.command IN (app||'.read-project',app||'.edit-project')
        GROUP BY g.subject HAVING bool_or(g.command=app||'.read-project') ORDER BY g.subject;
END;
$$;
CREATE FUNCTION webos_teams.take_document(app text,team uuid,target uuid,filename text,request_key uuid) RETURNS uuid
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE who text:=webos_teams.document_actor(app,'create'); f webos_teams.document_location; prior webos_teams.working_copy; copy_id uuid;
BEGIN
    IF request_key IS NULL OR filename IS NULL OR length(filename) NOT BETWEEN 1 AND 255 OR filename ~ '[/[:cntrl:]]'
       OR strpos(filename,chr(92))>0 OR NOT EXISTS(SELECT FROM webos_teams.document_format WHERE kind=app AND right(lower(filename),length(extension))=extension)
       THEN RAISE EXCEPTION 'Expected a project filename' USING ERRCODE='22023'; END IF;
    PERFORM pg_advisory_xact_lock(4831,0);
    f:=webos_teams.assigned_document(app,team,target,'read');
    SELECT * INTO prior FROM webos_teams.working_copy w WHERE (w.worker,w.request_id)=(who,request_key);
    IF FOUND THEN
        IF (prior.business,prior.project,prior.original_name) IS DISTINCT FROM (team,target,filename) THEN RAISE EXCEPTION 'Copy request differs' USING ERRCODE='WF409'; END IF;
        RETURN prior.item;
    END IF;
    SELECT a.id INTO STRICT copy_id FROM webos_files.content c,
        LATERAL webos_files.accept_file(ARRAY[filename],NULL,c.bytes,c.digest,NULL) a WHERE c.digest=f.digest;
    INSERT INTO webos_teams.working_copy VALUES(who,copy_id,team,target,f.ordinal,request_key,filename);
    RETURN copy_id;
END;
$$;
CREATE FUNCTION webos_teams.document_copy(app text,names text[]) RETURNS TABLE(business uuid,project uuid,base_revision text,permission text,name text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE who text:=webos_teams.document_actor(app,'read'); f record;
BEGIN
    SELECT * INTO STRICT f FROM webos_files.file_info(names);
    RETURN QUERY SELECT w.business,w.project,p.item::text||'.'||w.base_ordinal::text,t.permission,t.name
        FROM webos_teams.working_copy w JOIN webos_teams.project p USING(business,project)
        JOIN webos_teams.documents(app) t USING(business,project) WHERE (w.worker,w.item)=(who,f.id);
END;
$$;
CREATE FUNCTION webos_teams.submit_document(app text,team uuid,target uuid,names text[],expected_local text,expected_base text) RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE who text:=webos_teams.document_actor(app,'replace'); f webos_teams.document_location; local_file record;
    copy webos_teams.working_copy; result_token text; submitted bigint; base_ref bigint; result_ref bigint; edition bigint;
BEGIN
    PERFORM pg_advisory_xact_lock(4831,0);
    f:=webos_teams.assigned_document(app,team,target,'replace');
    SELECT * INTO STRICT local_file FROM webos_files.file_info(names);
    SELECT * INTO copy FROM webos_teams.working_copy w WHERE (w.worker,w.item,w.business,w.project)=(who,local_file.id,team,target) FOR UPDATE;
    IF NOT FOUND THEN RAISE EXCEPTION 'Your working copy is required' USING ERRCODE='42501'; END IF;
    SELECT accepted.token INTO result_token FROM webos_teams.submission s
        JOIN webos_exchange.revision_info src ON src.revision=s.proposed JOIN webos_exchange.revision_info base ON base.revision=s.base
        JOIN webos_exchange.revision_info accepted ON accepted.revision=s.accepted
        WHERE (src.subject,src.id,src.token)=(who,local_file.id,expected_local)
        AND (base.subject,base.id,base.token)=(f.owner_subject,f.item,expected_base);
    IF FOUND THEN RETURN result_token; END IF;
    IF expected_local IS DISTINCT FROM local_file.id::text||'.'||local_file.ordinal::text
        OR expected_base IS DISTINCT FROM f.item::text||'.'||copy.base_ordinal::text OR f.ordinal<>copy.base_ordinal
        OR f.document_key IS DISTINCT FROM webos_teams.native_key(app,who,local_file.id,local_file.ordinal) THEN
        RAISE EXCEPTION 'Project edition changed. Keep your working copy.' USING ERRCODE='WF409'; END IF;
    submitted:=webos_exchange.reference(who,local_file.id,local_file.ordinal);
    base_ref:=webos_exchange.reference(f.owner_subject,f.item,f.ordinal);
    edition:=f.ordinal;
    result_ref:=base_ref;
    IF f.digest<>local_file.digest THEN
        PERFORM webos_files.check_quota(f.owner_subject,local_file.size-f.size,0);
        edition:=edition+1;
        SET CONSTRAINTS webos_exchange.file_revision_owner_subject_item_ordinal_fkey DEFERRED;
        result_ref:=webos_exchange.reference(f.owner_subject,f.item,edition);
    END IF;
    INSERT INTO webos_teams.submission VALUES(submitted,base_ref,result_ref);
    IF result_ref<>base_ref THEN
        INSERT INTO webos_files.revision VALUES(f.owner_subject,f.item,edition,local_file.digest,who,clock_timestamp());
        SET CONSTRAINTS webos_exchange.file_revision_owner_subject_item_ordinal_fkey IMMEDIATE;
        IF f.document_key IS DISTINCT FROM webos_teams.native_key(app,f.owner_subject,f.item,edition) THEN
            RAISE EXCEPTION 'Native project capture failed' USING ERRCODE='22023'; END IF;
    END IF;
    UPDATE webos_teams.working_copy SET base_ordinal=edition WHERE (worker,item)=(who,local_file.id);
    RETURN f.item::text||'.'||edition::text;
END;
$$;
-- Used by app-owned revision capture triggers. A receipt authorizes only the
-- proposed bytes and exact owner edition inside the accepting transaction.
CREATE FUNCTION webos_teams.submitted_revision(app text,owner_id text,file_id uuid,edition bigint,by_actor text,content_digest text) RETURNS boolean
LANGUAGE sql STABLE SET search_path=pg_catalog AS $$
    SELECT by_actor=webos_files.active_subject() AND EXISTS(
        SELECT FROM webos_teams.submission s JOIN webos_exchange.file_revision dest ON dest.revision=s.accepted
        JOIN webos_exchange.revision_info src ON src.revision=s.proposed
        JOIN webos_teams.working_copy w ON (w.worker,w.item)=(src.subject,src.id)
        JOIN webos_teams.project p ON (p.business,p.project)=(w.business,w.project)
        WHERE (dest.owner_subject,dest.item,dest.ordinal)=(owner_id,file_id,edition) AND s.base<>s.accepted
        AND (src.subject,src.digest)=(by_actor,content_digest) AND (p.kind,p.owner_subject,p.item)=(app,owner_id,file_id))
$$;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA webos_teams FROM PUBLIC;
COMMIT;
