BEGIN;

-- At credit retirement, keep the exact accepted business edition and its
-- display location. The project binding already identifies its owner and item.
CREATE TABLE webos_teams.retired_project (
    business uuid,
    project uuid,
    revision bigint NOT NULL UNIQUE REFERENCES webos_exchange.file_revision,
    title text NOT NULL,
    catalog boolean NOT NULL,
    PRIMARY KEY (business,project),
    FOREIGN KEY (business,project) REFERENCES webos_teams.project
);
ALTER TABLE webos_teams.retired_project ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON TABLE webos_teams.retired_project FROM PUBLIC;

CREATE FUNCTION webos_teams.check_retired_project_revision() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog AS $$
BEGIN
    IF TG_OP='UPDATE' THEN
        RAISE EXCEPTION 'The archived business edition is immutable' USING ERRCODE='23514';
    END IF;
    PERFORM FROM webos_teams.project p JOIN webos_exchange.file_revision r
        ON (r.owner_subject,r.item)=(p.owner_subject,p.item)
        WHERE (p.business,p.project,r.revision)=(NEW.business,NEW.project,NEW.revision)
        FOR SHARE OF p,r;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'Archived revision does not belong to the business project' USING ERRCODE='23503';
    END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER check_retired_project_revision
BEFORE INSERT OR UPDATE ON webos_teams.retired_project
FOR EACH ROW EXECUTE FUNCTION webos_teams.check_retired_project_revision();

CREATE FUNCTION webos_teams.capture_retired_projects() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog AS $$
BEGIN
    -- This runs before process_due disables the login. A previously suspended
    -- owner or restricted Files home cannot gain new shared visibility.
    IF NOT EXISTS(SELECT FROM webos_ledger.retired r WHERE r.subject=NEW.subject)
        OR NOT webos_teams.available_to(NEW.subject) THEN
        RETURN NULL;
    END IF;
    PERFORM FROM webos_files.home h JOIN webos_files.home_permission hp USING(subject)
    WHERE h.subject=NEW.subject AND h.enabled AND h.state='ready' AND hp.operation='read' AND hp.allowed
    FOR SHARE OF h,hp;
    IF NOT FOUND THEN RETURN NULL; END IF;
    INSERT INTO webos_teams.retired_project (business,project,revision,title,catalog)
    SELECT p.business,p.project,webos_exchange.reference(p.owner_subject,p.item,e.ordinal),e.title,e.catalog
    FROM webos_teams.project p
    JOIN webos_teams.member m ON (m.business,m.subject,m.role)=(p.business,p.owner_subject,'manager')
    JOIN LATERAL (
        SELECT a.title,a.ordinal,true AS catalog FROM webos_files.current_app_project a
        JOIN webos_files.project_codec c USING(codec)
        WHERE (a.subject,a.id,c.app)=(p.owner_subject,p.item,p.kind)
        UNION ALL
        SELECT f.name,f.ordinal,false FROM webos_files.current_entry f
        WHERE (f.subject,f.id)=(p.owner_subject,p.item) AND NOT f.directory AND f.ordinal IS NOT NULL
    ) e ON true
    WHERE p.owner_subject=NEW.subject AND webos_files.app_available_to(p.kind,p.owner_subject)
    ORDER BY p.business,p.project
    ON CONFLICT (business,project) DO NOTHING;
    RETURN NULL;
END;
$$;
CREATE TRIGGER capture_retired_business_projects
AFTER INSERT ON webos_management.am_retiring
FOR EACH ROW EXECUTE FUNCTION webos_teams.capture_retired_projects();

-- This projection has no runtime grants. Its callers must authorize the
-- current signed recipient, app and exact command before returning any data.
CREATE VIEW webos_teams.retired_project_entry AS
SELECT a.business,a.project,r.subject,r.id,NULL::uuid AS parent,a.title AS name,false AS directory,
       r.ordinal,r.digest,r.size,a.catalog,p.kind
FROM webos_teams.retired_project a JOIN webos_teams.project p USING(business,project)
JOIN webos_exchange.revision_info r ON (r.revision,r.subject,r.id)=(a.revision,p.owner_subject,p.item);
REVOKE ALL ON TABLE webos_teams.retired_project_entry FROM PUBLIC;

CREATE FUNCTION webos_teams.archived_project_read(team uuid,target uuid,app text,capability text)
RETURNS webos_files.current_entry
LANGUAGE plpgsql SET search_path=pg_catalog AS $$
DECLARE who text:=webos_teams.document_actor(app,'read'); entry webos_files.current_entry;
BEGIN
    PERFORM FROM webos_teams.retired_project p
    JOIN webos_teams.project_grant g USING(business,project)
    JOIN webos_teams.member m ON (m.business,m.subject)=(g.business,g.subject)
    JOIN webos_teams.command c ON (c.kind,c.command)=(app,g.command)
    WHERE (p.business,p.project,g.subject,g.command)=(team,target,who,capability)
    FOR SHARE OF p,g,m,c;
    IF FOUND THEN
        SELECT r.subject,r.id,r.parent,r.name,r.directory,r.ordinal,r.digest,r.size INTO entry
        FROM webos_teams.retired_project_entry r WHERE (r.business,r.project,r.kind)=(team,target,app);
    END IF;
    RETURN entry;
END;
$$;

CREATE OR REPLACE FUNCTION webos_teams.retire_removed_file_project() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog AS $$
BEGIN
    DELETE FROM webos_teams.project p WHERE (p.owner_subject,p.item)=(OLD.subject,OLD.id)
      AND NOT EXISTS(SELECT FROM webos_teams.retired_project a WHERE (a.business,a.project)=(p.business,p.project));
    RETURN NULL;
END;
$$;

REVOKE ALL ON FUNCTION webos_teams.capture_retired_projects(),
    webos_teams.check_retired_project_revision(),
    webos_teams.archived_project_read(uuid,uuid,text,text) FROM PUBLIC;
CREATE OR REPLACE VIEW webos_teams.document_location AS
SELECT p.business,p.project,p.owner_subject,p.item,p.kind,e.name,e.ordinal,e.digest,e.size,s.document_key,e.catalog
FROM webos_teams.shared_document s JOIN webos_teams.project p USING(business,project)
JOIN (
    SELECT subject,id,name,ordinal,digest,size,false AS catalog,NULL::text AS app FROM webos_files.current_entry
    UNION ALL
    SELECT p.subject,p.id,p.title,p.ordinal,p.digest,p.size,true,c.app
      FROM webos_files.current_app_project p JOIN webos_files.project_codec c USING(codec)
) e ON (e.subject,e.id)=(p.owner_subject,p.item) AND (NOT e.catalog OR e.app=p.kind)
LEFT JOIN webos_files.app_preview v ON (v.subject,v.app)=(p.owner_subject,p.kind)
LEFT JOIN webos_files.released_app published ON published.app=p.kind
LEFT JOIN webos_files.command_only_account limited ON limited.subject=p.owner_subject
JOIN webos_identity.account a ON a.subject=p.owner_subject AND NOT a.disabled
LEFT JOIN webos_teams.enrolled en ON en.subject=p.owner_subject
LEFT JOIN webos_teams.registered_access registry ON registry.enabled
JOIN webos_teams.member m ON (m.business,m.subject,m.role)=(p.business,p.owner_subject,'manager')
JOIN webos_files.home h ON h.subject=p.owner_subject AND h.enabled AND h.state='ready'
JOIN webos_files.home_permission hp ON hp.subject=h.subject AND hp.operation='read' AND hp.allowed
WHERE ((published.app IS NOT NULL AND limited.subject IS NULL) OR v.subject IS NOT NULL)
  AND (registry.enabled IS TRUE OR en.subject IS NOT NULL)
  AND NOT EXISTS(SELECT FROM webos_teams.retired_project a1 WHERE (a1.business,a1.project)=(p.business,p.project))
UNION ALL
SELECT a.business,a.project,a.subject,a.id,a.kind,a.name,a.ordinal,a.digest,a.size,s.document_key,a.catalog
FROM webos_teams.retired_project_entry a JOIN webos_teams.shared_document s USING(business,project);

CREATE OR REPLACE FUNCTION webos_teams.assigned_document(app text,team uuid,target uuid,op text) RETURNS webos_teams.document_location
LANGUAGE plpgsql SET search_path=pg_catalog AS $$
DECLARE assignment webos_teams.project; f webos_teams.document_location; archived webos_files.current_entry;
BEGIN
    PERFORM webos_teams.document_actor(app,op);
    IF op='read' THEN
        archived:=webos_teams.archived_project_read(team,target,app,app||'.read-project');
    END IF;
    IF archived.id IS NULL THEN
        assignment:=webos_teams.assigned_project(team,target,app,app||'.read-project','read');
        IF op='replace' THEN PERFORM webos_teams.assigned_project(team,target,app,app||'.edit-project',op); END IF;
        IF NOT webos_files.app_available_to(app,assignment.owner_subject) THEN
            RAISE EXCEPTION 'Shared project unavailable' USING ERRCODE='42501';
        END IF;
    END IF;
    SELECT * INTO f FROM webos_teams.document_location l WHERE (l.business,l.project)=(team,target);
    IF NOT FOUND OR f.document_key IS DISTINCT FROM webos_teams.native_key(app,f.owner_subject,f.item,f.ordinal) THEN
        RAISE EXCEPTION 'Shared project unavailable' USING ERRCODE='42501'; END IF;
    RETURN f;
END;
$$;

CREATE OR REPLACE FUNCTION webos_teams.document_sources(app text) RETURNS TABLE(business uuid,project uuid,name text,permission text,catalog boolean)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE who text:=webos_teams.document_actor(app,'read');
BEGIN
    RETURN QUERY SELECT f.business,f.project,f.name,
        CASE WHEN archived.project IS NULL AND EXISTS(SELECT FROM webos_teams.project_grant e WHERE (e.business,e.project,e.subject,e.command)=
            (f.business,f.project,who,app||'.edit-project')) THEN 'edit' ELSE 'read' END,f.catalog
        FROM webos_teams.document_location f JOIN webos_teams.project_grant g USING(business,project)
        LEFT JOIN webos_teams.retired_project archived USING(business,project)
        WHERE f.kind=app AND g.subject=who AND g.command=app||'.read-project'
        AND webos_teams.native_key(app,f.owner_subject,f.item,f.ordinal)=f.document_key ORDER BY f.name,f.project;
END;
$$;

CREATE OR REPLACE FUNCTION webos_teams.take_document_revision(app text,team uuid,target uuid,filename text,request_key uuid,to_catalog boolean) RETURNS uuid
LANGUAGE plpgsql SET search_path=pg_catalog AS $$
DECLARE who text:=webos_teams.document_actor(app,'create'); f webos_teams.document_location; prior webos_teams.working_copy; copy_id uuid; archived_digest text;
BEGIN
    IF request_key IS NULL OR filename IS NULL OR
       (to_catalog AND (length(filename) NOT BETWEEN 1 AND 120 OR filename<>btrim(filename) OR filename ~ '[[:cntrl:]]')) OR
       (NOT to_catalog AND (length(filename) NOT BETWEEN 1 AND 255 OR filename ~ '[/[:cntrl:]]' OR strpos(filename,chr(92))>0
        OR NOT EXISTS(SELECT FROM webos_teams.document_format WHERE kind=app AND right(lower(filename),length(extension))=extension)))
       THEN RAISE EXCEPTION 'Expected a working copy name' USING ERRCODE='22023'; END IF;
    PERFORM pg_advisory_xact_lock(4831,0);
    f:=webos_teams.assigned_document(app,team,target,'read');
    IF f.catalog IS DISTINCT FROM to_catalog THEN
        RAISE EXCEPTION 'Choose the matching working copy action' USING ERRCODE='22023';
    END IF;
    SELECT * INTO prior FROM webos_teams.working_copy w WHERE (w.worker,w.request_id)=(who,request_key);
    IF FOUND THEN
        IF (prior.business,prior.project,prior.original_name) IS DISTINCT FROM (team,target,filename) THEN RAISE EXCEPTION 'Copy request differs' USING ERRCODE='WF409'; END IF;
        RETURN prior.item;
    END IF;
    IF to_catalog THEN
        SELECT saved.id INTO STRICT copy_id FROM webos_files.revision p,
             LATERAL webos_files.save_app_project(p.codec,gen_random_uuid(),filename,NULL,
                 webos_files.revision_bytes(f.owner_subject,f.item,f.ordinal)) saved
             WHERE (p.subject,p.id,p.ordinal)=(f.owner_subject,f.item,f.ordinal);
    ELSE
        SELECT r.opaque_digest INTO archived_digest FROM webos_files.revision r
            WHERE (r.subject,r.id,r.ordinal)=(f.owner_subject,f.item,f.ordinal) AND r.codec IS NULL
              AND EXISTS(SELECT FROM webos_teams.document_format d JOIN webos_files.project_extension x USING(extension)
                         JOIN webos_files.project_codec c USING(codec)
                         WHERE d.kind=take_document_revision.app AND c.app=take_document_revision.app AND c.preserve_opaque_team_copy);
        IF archived_digest IS NULL THEN
            SELECT a.id INTO STRICT copy_id FROM webos_files.accept_file(ARRAY[filename],NULL,
                webos_files.revision_bytes(f.owner_subject,f.item,f.ordinal),f.digest,NULL) a;
        ELSE
            IF EXISTS(SELECT FROM webos_files.find_entry(who,ARRAY[filename])) THEN
                RAISE EXCEPTION 'File already exists' USING ERRCODE='WF409';
            END IF;
            PERFORM webos_files.check_quota(who,f.size,1);
            copy_id:=webos_files.new_item(who,ARRAY[filename],false);
            INSERT INTO webos_files.revision(subject,id,ordinal,digest,actor,accepted_at)
                VALUES(who,copy_id,1,archived_digest,who,clock_timestamp());
            IF f.document_key IS DISTINCT FROM webos_teams.native_key(app,who,copy_id,1)
               OR NOT EXISTS(SELECT FROM webos_files.preview_item p WHERE (p.subject,p.id,p.app)=(who,copy_id,take_document_revision.app))
               OR NOT EXISTS(SELECT FROM webos_files.versioned_item v WHERE (v.subject,v.id)=(who,copy_id)) THEN
                RAISE EXCEPTION 'Archived working copy could not be admitted' USING ERRCODE='22023';
            END IF;
        END IF;
    END IF;
    INSERT INTO webos_teams.working_copy VALUES(who,copy_id,team,target,f.ordinal,request_key,filename);
    RETURN copy_id;
END;
$$;

COMMIT;
