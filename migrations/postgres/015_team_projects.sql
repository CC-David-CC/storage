BEGIN;
CREATE SCHEMA webos_teams;

-- Enrollment is an operator-owned canary switch for an immutable WebOS account.
CREATE TABLE webos_teams.enrolled (
    subject text PRIMARY KEY REFERENCES webos_identity.subject
);
CREATE TABLE webos_teams.business (
    id uuid PRIMARY KEY, name text NOT NULL CHECK (name=btrim(name) AND length(name) BETWEEN 1 AND 120)
);
CREATE TABLE webos_teams.member (
    business uuid REFERENCES webos_teams.business, subject text REFERENCES webos_identity.subject,
    role text NOT NULL CHECK (role IN ('manager','worker')), PRIMARY KEY (business,subject)
);
-- A project references a live Files item. Rename preserves assignments. Deleting the item retires them.
CREATE TABLE webos_teams.project (
    business uuid REFERENCES webos_teams.business, project uuid DEFAULT gen_random_uuid(),
    owner_subject text NOT NULL, item uuid NOT NULL, kind text NOT NULL,
    PRIMARY KEY (business,project), UNIQUE (owner_subject,item),
    FOREIGN KEY (owner_subject,item) REFERENCES webos_files.location ON DELETE CASCADE
);
-- Each application migration registers its supported command names.
CREATE TABLE webos_teams.command (
    kind text NOT NULL, command text PRIMARY KEY, CHECK (starts_with(command,kind||'.'))
);
CREATE TABLE webos_teams.project_grant (
    business uuid, project uuid, subject text, command text REFERENCES webos_teams.command(command),
    PRIMARY KEY (business,project,subject,command),
    FOREIGN KEY (business,project) REFERENCES webos_teams.project ON DELETE CASCADE,
    FOREIGN KEY (business,subject) REFERENCES webos_teams.member ON DELETE CASCADE
);
ALTER TABLE webos_teams.enrolled ENABLE ROW LEVEL SECURITY;
ALTER TABLE webos_teams.business ENABLE ROW LEVEL SECURITY;
ALTER TABLE webos_teams.member ENABLE ROW LEVEL SECURITY;
ALTER TABLE webos_teams.project ENABLE ROW LEVEL SECURITY;
ALTER TABLE webos_teams.command ENABLE ROW LEVEL SECURITY;
ALTER TABLE webos_teams.project_grant ENABLE ROW LEVEL SECURITY;

CREATE FUNCTION webos_teams.actor(operation text) RETURNS text
LANGUAGE plpgsql SET search_path=pg_catalog AS $$
DECLARE who text := webos_files.actor_for(operation);
BEGIN
    PERFORM FROM webos_teams.enrolled WHERE subject=who FOR SHARE;
    IF NOT FOUND THEN RAISE EXCEPTION 'Team access unavailable' USING ERRCODE='42501'; END IF;
    RETURN who;
END;
$$;

CREATE FUNCTION webos_teams.manager(team uuid) RETURNS text
LANGUAGE plpgsql SET search_path=pg_catalog AS $$
DECLARE who text := webos_teams.actor('replace');
BEGIN
    PERFORM FROM webos_teams.member m WHERE m.business=team AND m.subject=who AND m.role='manager' FOR SHARE;
    IF NOT FOUND THEN RAISE EXCEPTION 'Team manager required' USING ERRCODE='42501'; END IF;
    RETURN who;
END;
$$;

CREATE FUNCTION webos_teams.create_business(team uuid, label text) RETURNS uuid
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE who text := webos_teams.actor('create');
BEGIN
    INSERT INTO webos_teams.business VALUES(team,label) ON CONFLICT DO NOTHING;
    IF FOUND THEN
        INSERT INTO webos_teams.member VALUES(team,who,'manager');
    ELSE
        PERFORM webos_teams.manager(team);
        IF NOT EXISTS (SELECT FROM webos_teams.business WHERE id=team AND name=label) THEN
            RAISE EXCEPTION 'Business name differs' USING ERRCODE='WF409';
        END IF;
    END IF;
    RETURN team;
END;
$$;

CREATE FUNCTION webos_teams.set_worker(team uuid, worker text, active boolean) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
BEGIN
    PERFORM webos_teams.manager(team);
    IF active IS NULL OR worker IS NULL THEN RAISE EXCEPTION 'Member and state required' USING ERRCODE='22023'; END IF;
    IF active THEN
        PERFORM FROM webos_identity.account a JOIN webos_teams.enrolled e USING(subject)
         WHERE a.subject=worker AND NOT a.disabled FOR SHARE OF a,e;
        IF NOT FOUND THEN RAISE EXCEPTION 'Worker unavailable' USING ERRCODE='42501'; END IF;
        INSERT INTO webos_teams.member VALUES(team,worker,'worker') ON CONFLICT DO NOTHING;
    ELSE
        DELETE FROM webos_teams.member WHERE business=team AND subject=worker AND role='worker';
    END IF;
    IF EXISTS (SELECT FROM webos_teams.member WHERE business=team AND subject=worker AND role='manager') THEN
        RAISE EXCEPTION 'Expected a worker membership' USING ERRCODE='22023';
    END IF;
END;
$$;

-- Internal interface for an app that validated this exact file and revision.
CREATE FUNCTION webos_teams.bind_project(team uuid, names text[], expected text, app text) RETURNS uuid
LANGUAGE plpgsql SET search_path=pg_catalog AS $$
DECLARE who text := webos_teams.manager(team); entry record; result uuid;
BEGIN
    PERFORM pg_advisory_xact_lock(4831,0);
    SELECT * INTO STRICT entry FROM webos_files.file_info(names);
    IF expected IS DISTINCT FROM entry.id::text||'.'||entry.ordinal::text THEN
        RAISE EXCEPTION 'Saved project changed' USING ERRCODE='WF409';
    END IF;
    INSERT INTO webos_teams.project (business,owner_subject,item,kind) VALUES(team,who,entry.id,app)
        ON CONFLICT (owner_subject,item) DO NOTHING;
    SELECT p.project INTO result FROM webos_teams.project p WHERE p.owner_subject=who AND p.item=entry.id
        AND p.business=team AND p.kind=app;
    IF NOT FOUND THEN RAISE EXCEPTION 'Project already assigned' USING ERRCODE='WF409'; END IF;
    RETURN result;
END;
$$;

CREATE FUNCTION webos_teams.set_grant(team uuid, target uuid, worker text, capability text, active boolean)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
BEGIN
    PERFORM webos_teams.manager(team);
    IF active IS NULL THEN RAISE EXCEPTION 'Grant state required' USING ERRCODE='22023'; END IF;
    PERFORM FROM webos_teams.member m WHERE m.business=team AND m.subject=worker AND m.role='worker' FOR SHARE;
    IF NOT FOUND THEN RAISE EXCEPTION 'Worker membership required' USING ERRCODE='42501'; END IF;
    PERFORM FROM webos_teams.project p JOIN webos_teams.command c ON c.kind=p.kind
        WHERE p.business=team AND p.project=target AND c.command=capability FOR SHARE OF p,c;
    IF NOT FOUND THEN RAISE EXCEPTION 'Project command unavailable' USING ERRCODE='42501'; END IF;
    IF active THEN
        INSERT INTO webos_teams.project_grant VALUES(team,target,worker,capability) ON CONFLICT DO NOTHING;
    ELSE
        DELETE FROM webos_teams.project_grant WHERE business=team AND project=target AND subject=worker AND command=capability;
    END IF;
END;
$$;

-- Application-owned commands call this in the same transaction as their read or write.
-- Lock membership before its dependent grant, matching membership removal's cascade.
CREATE FUNCTION webos_teams.assigned_project(team uuid, target uuid, app text, capability text, operation text)
RETURNS webos_teams.project LANGUAGE plpgsql SET search_path=pg_catalog AS $$
DECLARE who text := webos_teams.actor(operation); result webos_teams.project;
BEGIN
    PERFORM FROM webos_teams.member WHERE business=team AND subject=who FOR SHARE;
    IF NOT FOUND THEN RAISE EXCEPTION 'Project access required' USING ERRCODE='42501'; END IF;
    SELECT p.* INTO result FROM webos_teams.project p JOIN webos_teams.command c ON c.kind=p.kind
        JOIN webos_teams.project_grant g ON (g.business,g.project,g.command)=(p.business,p.project,c.command)
        JOIN webos_identity.account a ON a.subject=p.owner_subject
        JOIN webos_teams.enrolled e ON e.subject=p.owner_subject
        JOIN webos_teams.member m ON (m.business,m.subject)=(p.business,p.owner_subject)
        JOIN webos_files.home h ON h.subject=p.owner_subject
        JOIN webos_files.home_permission hp ON hp.subject=h.subject
        WHERE p.business=team AND p.project=target AND p.kind=app AND g.subject=who AND c.command=capability
            AND m.role='manager' AND NOT a.disabled AND h.enabled AND h.state='ready' AND hp.operation=assigned_project.operation AND hp.allowed
        FOR SHARE OF p,c,g,a,e,m,h,hp;
    IF NOT FOUND THEN RAISE EXCEPTION 'Project access required' USING ERRCODE='42501'; END IF;
    RETURN result;
END;
$$;
CREATE FUNCTION webos_teams.my_businesses() RETURNS TABLE(id uuid,name text,role text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE who text := webos_teams.actor('read');
BEGIN
    RETURN QUERY SELECT b.id,b.name,m.role FROM webos_teams.business b JOIN webos_teams.member m ON m.business=b.id
        WHERE m.subject=who ORDER BY b.name,b.id;
END;
$$;

REVOKE ALL ON ALL FUNCTIONS IN SCHEMA webos_teams FROM PUBLIC;
COMMIT;
