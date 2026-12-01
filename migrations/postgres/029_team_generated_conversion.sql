BEGIN;

-- Keep a worker's saved legacy proposal intact. Use the registered codec for
-- new manager revisions even when both accepted files precede the conversion.
CREATE OR REPLACE FUNCTION webos_teams.submit_document(app text,team uuid,target uuid,names text[],expected_local text,expected_base text) RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE who text:=webos_teams.document_actor(app,'replace'); f webos_teams.document_location; local_file record;
    copy webos_teams.working_copy; result_token text; submitted bigint; base_ref bigint; result_ref bigint; edition bigint;
    spec webos_files.project_codec; body bytea; source_codec text; data jsonb; raw text;
    saved_digest text; saved_size bigint; changed boolean;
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
    changed:=f.digest<>local_file.digest;
    IF changed THEN
        SELECT r.codec INTO STRICT source_codec FROM webos_files.revision r
            WHERE (r.subject,r.id,r.ordinal)=(who,local_file.id,local_file.ordinal);
        SELECT c.* INTO spec FROM webos_files.project_codec c WHERE c.codec=coalesce(
            (SELECT r.codec FROM webos_files.revision r WHERE (r.subject,r.id,r.ordinal)=(f.owner_subject,f.item,f.ordinal)),
            source_codec,
            (SELECT x.codec FROM webos_files.project_extension x JOIN webos_teams.document_format d USING(extension)
             WHERE d.kind=submit_document.app));
        IF spec.codec IS NOT NULL THEN
            IF spec.app<>app THEN RAISE EXCEPTION 'Working copy belongs to another app' USING ERRCODE='22023'; END IF;
            raw:=convert_from(webos_files.revision_bytes(who,local_file.id,local_file.ordinal),'UTF8');
            IF NOT (raw IS JSON OBJECT WITH UNIQUE KEYS) THEN
                RAISE EXCEPTION 'Expected a project object with unique keys' USING ERRCODE='22023'; END IF;
            data:=raw::jsonb;
            IF source_codec IS NULL THEN
                changed:=convert_from(webos_files.revision_bytes(f.owner_subject,f.item,f.ordinal),'UTF8')::jsonb IS DISTINCT FROM data;
            END IF;
        END IF;
    END IF;
    IF changed THEN
        edition:=edition+1;
        SET CONSTRAINTS webos_exchange.file_revision_owner_subject_item_ordinal_fkey DEFERRED;
        result_ref:=webos_exchange.reference(f.owner_subject,f.item,edition);
    END IF;
    INSERT INTO webos_teams.submission VALUES(submitted,base_ref,result_ref);
    IF result_ref<>base_ref THEN
        IF spec.codec IS NULL THEN
            PERFORM webos_files.check_quota(f.owner_subject,local_file.size-f.size,0);
            INSERT INTO webos_files.revision VALUES(f.owner_subject,f.item,edition,local_file.digest,who,clock_timestamp());
        ELSE
            body:=webos_files.write_generated(spec,f.owner_subject,f.item,edition,data);
            saved_digest:=encode(sha256(body),'hex');
            saved_size:=octet_length(body);
            -- A generated proposal carries its canonical bytes. An earlier
            -- opaque proposal must keep every fact when its wire form changes.
            IF (source_codec IS NOT NULL AND (saved_digest,saved_size) IS DISTINCT FROM (local_file.digest,local_file.size))
               OR (source_codec IS NULL AND convert_from(body,'UTF8')::jsonb IS DISTINCT FROM data) THEN
                RAISE EXCEPTION 'Team revision differs from the submitted copy' USING ERRCODE='WF409';
            END IF;
            PERFORM webos_files.check_quota(f.owner_subject,saved_size-f.size,0);
            INSERT INTO webos_files.preview_item VALUES(f.owner_subject,f.item,spec.app) ON CONFLICT DO NOTHING;
            IF NOT EXISTS(SELECT FROM webos_files.preview_item p WHERE (p.subject,p.id,p.app)=(f.owner_subject,f.item,spec.app)) THEN
                RAISE EXCEPTION 'File belongs to another app' USING ERRCODE='22023'; END IF;
            INSERT INTO webos_files.revision(subject,id,ordinal,digest,actor,accepted_at,codec,export_size)
                VALUES(f.owner_subject,f.item,edition,saved_digest,who,clock_timestamp(),spec.codec,saved_size);
        END IF;
        SET CONSTRAINTS webos_exchange.file_revision_owner_subject_item_ordinal_fkey IMMEDIATE;
        IF f.document_key IS DISTINCT FROM webos_teams.native_key(app,f.owner_subject,f.item,edition) THEN
            RAISE EXCEPTION 'Native project capture failed' USING ERRCODE='22023'; END IF;
    END IF;
    UPDATE webos_teams.working_copy SET base_ordinal=edition WHERE (worker,item)=(who,local_file.id);
    RETURN f.item::text||'.'||edition::text;
END;
$$;
COMMIT;
