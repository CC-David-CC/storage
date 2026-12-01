BEGIN;

-- An app project has a stable item and revision chain. Only Files items have
-- locations. A project's current title belongs to its catalog entry.
CREATE TABLE webos_files.app_project (
    subject text NOT NULL,
    id uuid NOT NULL,
    codec text NOT NULL REFERENCES webos_files.project_codec,
    title text NOT NULL CHECK (char_length(title) BETWEEN 1 AND 120 AND title=btrim(title)
                              AND title !~ '[[:cntrl:]]'),
    PRIMARY KEY (subject,id),
    FOREIGN KEY (subject,id) REFERENCES webos_files.item
);
ALTER TABLE webos_files.app_project ENABLE ROW LEVEL SECURITY;

CREATE VIEW webos_files.current_app_project AS
SELECT p.subject,p.id,p.codec,p.title,r.ordinal,r.digest,r.export_size::bigint AS size
FROM webos_files.app_project p
JOIN LATERAL (
    SELECT revision.ordinal, revision.digest, revision.export_size
    FROM webos_files.revision revision
    WHERE (revision.subject,revision.id)=(p.subject,p.id)
    ORDER BY revision.ordinal DESC LIMIT 1
) r ON true;

-- Project rows and named files share the existing capacity and writer lock.
CREATE OR REPLACE FUNCTION webos_files.check_quota(owner_id text, extra_bytes bigint, extra_entries int)
RETURNS void LANGUAGE plpgsql SET search_path=pg_catalog AS $$
DECLARE cfg webos_files.tree_config%ROWTYPE; violated boolean;
BEGIN
    IF extra_bytes<=0 AND extra_entries<=0 THEN RETURN; END IF;
    SELECT * INTO STRICT cfg FROM webos_files.tree_config;
    SELECT coalesce(sum(size) FILTER (WHERE subject=owner_id),0)+extra_bytes>cfg.home_bytes
       OR coalesce(sum(size),0)+extra_bytes>cfg.total_bytes
       OR count(*) FILTER (WHERE subject=owner_id)+extra_entries>cfg.home_entries
       OR count(*)+extra_entries>cfg.total_entries INTO violated
    FROM (SELECT subject,size FROM webos_files.current_entry
          UNION ALL SELECT subject,size FROM webos_files.current_app_project) occupied;
    IF violated THEN RAISE EXCEPTION 'Storage quota exceeded' USING ERRCODE='42501'; END IF;
END;
$$;

-- App-owned wrappers select a fixed codec. These helpers have no direct
-- gateway grants and evaluate both live app admission and book read policy.
CREATE FUNCTION webos_files.require_app_project(selected text, operation text)
RETURNS text LANGUAGE plpgsql SET search_path=pg_catalog AS $$
DECLARE who text := webos_files.actor_for(operation);
DECLARE spec webos_files.project_codec;
BEGIN
    SELECT * INTO STRICT spec FROM webos_files.project_codec WHERE codec=selected;
    IF NOT webos_files.preview_available(spec.app) THEN
        RAISE EXCEPTION 'Project preview unavailable' USING ERRCODE='42501';
    END IF;
    IF spec.read_guard IS NOT NULL THEN
        EXECUTE format('SELECT %I.%I($1)',spec.function_schema,spec.read_guard) USING who;
    END IF;
    RETURN who;
END;
$$;

CREATE FUNCTION webos_files.list_app_projects(selected text, after_id uuid)
RETURNS TABLE(id uuid,title text,revision text,digest text,size bigint)
LANGUAGE plpgsql SET search_path=pg_catalog AS $$
DECLARE who text := webos_files.require_app_project(selected,'list');
BEGIN
    RETURN QUERY SELECT p.id,p.title,p.id::text||'.'||p.ordinal,p.digest,p.size
    FROM webos_files.current_app_project p
    WHERE p.subject=who AND p.codec=selected AND (after_id IS NULL OR p.id>after_id)
    ORDER BY p.id LIMIT 65;
END;
$$;

CREATE FUNCTION webos_files.open_app_project(selected text, item_id uuid, expected text)
RETURNS TABLE(id uuid,title text,revision text,digest text,size bigint,body bytea)
LANGUAGE plpgsql SET search_path=pg_catalog AS $$
DECLARE who text := webos_files.require_app_project(selected,'read');
DECLARE project webos_files.current_app_project;
BEGIN
    SELECT * INTO project FROM webos_files.current_app_project p
    WHERE (p.subject,p.id,p.codec)=(who,item_id,selected);
    IF NOT FOUND THEN RAISE EXCEPTION 'Project unavailable' USING ERRCODE='WF404'; END IF;
    IF expected IS NOT NULL AND expected IS DISTINCT FROM project.id::text||'.'||project.ordinal THEN
        RAISE EXCEPTION 'Project revision changed' USING ERRCODE='WF409';
    END IF;
    RETURN QUERY SELECT project.id,project.title,project.id::text||'.'||project.ordinal,
        project.digest,project.size,webos_files.revision_bytes(who,project.id,project.ordinal);
END;
$$;

CREATE FUNCTION webos_files.save_app_project(selected text, item_id uuid, project_title text, expected text, source bytea)
RETURNS TABLE(id uuid,title text,revision text,digest text,size bigint)
LANGUAGE plpgsql SET search_path=pg_catalog AS $$
DECLARE who text:=webos_files.require_app_project(selected,CASE WHEN expected IS NULL THEN 'create' ELSE 'replace' END);
DECLARE prior webos_files.current_app_project;
DECLARE spec webos_files.project_codec;
DECLARE edition bigint;
DECLARE doc jsonb;
DECLARE outgoing bytea;
DECLARE accepted text;
DECLARE length bigint;
BEGIN
    IF item_id IS NULL OR project_title IS NULL OR char_length(project_title) NOT BETWEEN 1 AND 120
        OR project_title<>btrim(project_title) OR project_title ~ '[[:cntrl:]]'
        OR source IS NULL OR octet_length(source) NOT BETWEEN 1 AND 134217728 THEN
        RAISE EXCEPTION 'Invalid project save' USING ERRCODE='22023';
    END IF;
    BEGIN
        IF NOT (convert_from(source,'UTF8') IS JSON OBJECT WITH UNIQUE KEYS) THEN
            RAISE EXCEPTION 'Expected a project object with unique keys' USING ERRCODE='22023';
        END IF;
        doc:=convert_from(source,'UTF8')::jsonb;
    EXCEPTION WHEN data_exception THEN
        RAISE EXCEPTION 'Invalid project JSON' USING ERRCODE='22023';
    END;
    PERFORM pg_advisory_xact_lock(4831,0);
    SELECT * INTO prior FROM webos_files.current_app_project p
    WHERE (p.subject,p.id,p.codec)=(who,item_id,selected);
    IF FOUND THEN
        IF expected IS DISTINCT FROM prior.id::text||'.'||prior.ordinal
            AND (expected IS NOT NULL OR prior.ordinal<>1 OR prior.title<>project_title) THEN
            RAISE EXCEPTION 'Project revision changed' USING ERRCODE='WF409';
        END IF;
        IF prior.title=project_title AND doc=convert_from(webos_files.revision_bytes(who,prior.id,prior.ordinal),'UTF8')::jsonb THEN
            RETURN QUERY SELECT prior.id,prior.title,prior.id::text||'.'||prior.ordinal,prior.digest,prior.size;
            RETURN;
        END IF;
        IF expected IS NULL THEN RAISE EXCEPTION 'Project identifier already used' USING ERRCODE='WF409'; END IF;
    ELSIF expected IS NOT NULL THEN
        RAISE EXCEPTION 'Project unavailable' USING ERRCODE='WF404';
    ELSE
        PERFORM webos_files.check_quota(who,0,1);
        INSERT INTO webos_files.item(subject,id,directory) VALUES(who,item_id,false);
        INSERT INTO webos_files.app_project VALUES(who,item_id,selected,project_title);
    END IF;
    SELECT * INTO STRICT spec FROM webos_files.project_codec WHERE codec=selected;
    edition:=coalesce(prior.ordinal,0)+1;
    outgoing:=webos_files.write_generated(spec,who,item_id,edition,doc);
    accepted:=encode(sha256(outgoing),'hex');
    length:=octet_length(outgoing);
    PERFORM webos_files.check_quota(who,length-coalesce(prior.size,0),CASE WHEN prior.id IS NULL THEN 1 ELSE 0 END);
    INSERT INTO webos_files.revision(subject,id,ordinal,digest,actor,accepted_at,codec,export_size)
        VALUES(who,item_id,edition,accepted,who,clock_timestamp(),selected,length);
    UPDATE webos_files.app_project p SET title=project_title WHERE (p.subject,p.id)=(who,item_id);
    RETURN QUERY SELECT item_id,project_title,item_id::text||'.'||edition,accepted,length;
END;
$$;

REVOKE ALL ON FUNCTION webos_files.require_app_project(text,text),webos_files.list_app_projects(text,uuid),
    webos_files.open_app_project(text,uuid,text),webos_files.save_app_project(text,uuid,text,text,bytea) FROM PUBLIC;
COMMIT;
