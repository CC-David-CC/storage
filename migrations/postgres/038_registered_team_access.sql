BEGIN;

-- A team enrollment grants eligibility to use team commands. The member and
-- project-grant relations continue to determine who can exercise a command.
CREATE TABLE webos_teams.registered_access (
    enabled boolean PRIMARY KEY CHECK(enabled)
);
ALTER TABLE webos_teams.registered_access ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON TABLE webos_teams.registered_access FROM PUBLIC;

CREATE FUNCTION webos_teams.available_to(account_id text) RETURNS boolean
LANGUAGE plpgsql SET search_path=pg_catalog AS $$
BEGIN
    PERFORM FROM webos_identity.account a WHERE a.subject=account_id AND NOT a.disabled FOR SHARE;
    IF NOT FOUND THEN RETURN false; END IF;
    PERFORM FROM webos_teams.registered_access r WHERE r.enabled FOR SHARE;
    IF FOUND THEN RETURN true; END IF;
    PERFORM FROM webos_teams.enrolled e WHERE e.subject=account_id FOR SHARE;
    RETURN FOUND;
END;
$$;

REVOKE ALL ON FUNCTION webos_teams.available_to(text) FROM PUBLIC;

CREATE OR REPLACE FUNCTION webos_teams.actor(operation text) RETURNS text
LANGUAGE plpgsql SET search_path=pg_catalog AS $$
DECLARE who text := webos_files.actor_for(operation);
BEGIN
    IF NOT webos_teams.available_to(who) THEN RAISE EXCEPTION 'Team access unavailable' USING ERRCODE='42501'; END IF;
    RETURN who;
END;
$$;

CREATE OR REPLACE FUNCTION webos_teams.set_worker(team uuid, worker text, active boolean) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
BEGIN
    PERFORM webos_teams.manager(team);
    IF active IS NULL OR worker IS NULL THEN RAISE EXCEPTION 'Member and state required' USING ERRCODE='22023'; END IF;
    IF active THEN
        IF NOT webos_teams.available_to(worker) THEN RAISE EXCEPTION 'Worker unavailable' USING ERRCODE='42501'; END IF;
        INSERT INTO webos_teams.member VALUES(team,worker,'worker') ON CONFLICT DO NOTHING;
    ELSE
        DELETE FROM webos_teams.member WHERE business=team AND subject=worker AND role='worker';
    END IF;
    IF EXISTS (SELECT FROM webos_teams.member WHERE business=team AND subject=worker AND role='manager') THEN
        RAISE EXCEPTION 'Expected a worker membership' USING ERRCODE='22023';
    END IF;
END;
$$;

CREATE OR REPLACE FUNCTION webos_teams.assigned_project(team uuid, target uuid, app text, capability text, operation text)
RETURNS webos_teams.project LANGUAGE plpgsql SET search_path=pg_catalog AS $$
DECLARE who text := webos_teams.actor(operation); result webos_teams.project;
BEGIN
    PERFORM FROM webos_teams.member WHERE business=team AND subject=who FOR SHARE;
    IF NOT FOUND THEN RAISE EXCEPTION 'Project access required' USING ERRCODE='42501'; END IF;
    SELECT p.* INTO result FROM webos_teams.project p JOIN webos_teams.command c ON c.kind=p.kind
        JOIN webos_teams.project_grant g ON (g.business,g.project,g.command)=(p.business,p.project,c.command)
        JOIN webos_identity.account a ON a.subject=p.owner_subject
        JOIN webos_teams.member m ON (m.business,m.subject)=(p.business,p.owner_subject)
        JOIN webos_files.home h ON h.subject=p.owner_subject
        JOIN webos_files.home_permission hp ON hp.subject=h.subject
        WHERE p.business=team AND p.project=target AND p.kind=app AND g.subject=who AND c.command=capability
            AND m.role='manager' AND NOT a.disabled AND h.enabled AND h.state='ready'
            AND hp.operation=assigned_project.operation AND hp.allowed AND webos_teams.available_to(p.owner_subject)
        FOR SHARE OF p,c,g,a,m,h,hp;
    IF NOT FOUND THEN RAISE EXCEPTION 'Project access required' USING ERRCODE='42501'; END IF;
    RETURN result;
END;
$$;

CREATE OR REPLACE FUNCTION webos_teams.assigned_document(app text,team uuid,target uuid,op text) RETURNS webos_teams.document_location
LANGUAGE plpgsql SET search_path=pg_catalog AS $$
DECLARE assignment webos_teams.project; f webos_teams.document_location;
BEGIN
    PERFORM webos_teams.document_actor(app,op);
    assignment:=webos_teams.assigned_project(team,target,app,app||'.read-project','read');
    IF op='replace' THEN PERFORM webos_teams.assigned_project(team,target,app,app||'.edit-project',op); END IF;
    IF NOT webos_files.app_available_to(app,assignment.owner_subject) THEN
        RAISE EXCEPTION 'Shared project unavailable' USING ERRCODE='42501';
    END IF;
    SELECT * INTO f FROM webos_teams.document_location l WHERE (l.business,l.project)=(team,target);
    IF NOT FOUND OR f.document_key IS DISTINCT FROM webos_teams.native_key(app,f.owner_subject,f.item,f.ordinal) THEN
        RAISE EXCEPTION 'Shared project unavailable' USING ERRCODE='42501'; END IF;
    RETURN f;
END;
$$;

CREATE OR REPLACE FUNCTION webos_teams.share_document_revision(app text,team uuid,names text[],catalog_id uuid,expected text,worker_id text,permission text) RETURNS uuid
LANGUAGE plpgsql SET search_path=pg_catalog AS $$
DECLARE who text:=webos_teams.document_actor(app,'replace'); file record; target uuid; key text;
BEGIN
    IF permission IS NULL OR permission NOT IN ('read','edit','none') THEN RAISE EXCEPTION 'Invalid project permission' USING ERRCODE='22023'; END IF;
    PERFORM pg_advisory_xact_lock(4831,0);
    PERFORM webos_teams.manager(team);
    SELECT * INTO STRICT file FROM webos_teams.current_document(app,names,catalog_id);
    IF expected IS DISTINCT FROM file.id::text||'.'||file.ordinal::text THEN RAISE EXCEPTION 'Project changed' USING ERRCODE='WF409'; END IF;
    IF permission='none' THEN
        SELECT project INTO target FROM webos_teams.project WHERE (business,owner_subject,item,kind)=(team,who,file.id,app);
        DELETE FROM webos_teams.project_grant g WHERE (g.business,g.project,g.subject)=(team,target,worker_id)
            AND g.command IN (app||'.read-project',app||'.edit-project');
        RETURN target;
    END IF;
    key:=webos_teams.native_key(app,who,file.id,file.ordinal);
    IF key IS NULL THEN RAISE EXCEPTION 'Saved native project required' USING ERRCODE='22023'; END IF;
    IF NOT webos_files.app_available_to(app,worker_id) OR NOT webos_teams.available_to(worker_id) THEN
        RAISE EXCEPTION 'Worker unavailable' USING ERRCODE='42501';
    END IF;
    target:=CASE WHEN file.catalog THEN webos_teams.bind_app_project(team,file.id,expected,file.codec)
                 ELSE webos_teams.bind_project(team,names,expected,app) END;
    INSERT INTO webos_teams.shared_document VALUES(team,target,key) ON CONFLICT DO NOTHING;
    IF NOT EXISTS(SELECT FROM webos_teams.shared_document s WHERE (s.business,s.project,s.document_key)=(team,target,key)) THEN
        RAISE EXCEPTION 'File now contains a different project' USING ERRCODE='WF409'; END IF;
    PERFORM webos_teams.set_grant(team,target,worker_id,app||'.read-project',true);
    PERFORM webos_teams.set_grant(team,target,worker_id,app||'.edit-project',permission='edit');
    RETURN target;
END;
$$;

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
JOIN webos_identity.account a ON a.subject=p.owner_subject AND NOT a.disabled
LEFT JOIN webos_teams.enrolled en ON en.subject=p.owner_subject
LEFT JOIN webos_teams.registered_access registry ON registry.enabled
JOIN webos_teams.member m ON (m.business,m.subject,m.role)=(p.business,p.owner_subject,'manager')
JOIN webos_files.home h ON h.subject=p.owner_subject AND h.enabled AND h.state='ready'
JOIN webos_files.home_permission hp ON hp.subject=h.subject AND hp.operation='read' AND hp.allowed
WHERE (published.app IS NOT NULL OR v.subject IS NOT NULL)
  AND (registry.enabled IS TRUE OR en.subject IS NOT NULL);

COMMIT;
