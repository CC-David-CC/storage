BEGIN;

-- Dedicated scoped service identities keep explicitly enrolled access. An
-- ordinary release does not grant them the app editor automatically.
CREATE TABLE webos_files.command_only_account (
    subject text PRIMARY KEY REFERENCES webos_identity.subject
);
ALTER TABLE webos_files.command_only_account ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON TABLE webos_files.command_only_account FROM PUBLIC;

CREATE FUNCTION webos_files.lock_release_subject() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog AS $$
BEGIN
    IF TG_OP='UPDATE' THEN
        RAISE EXCEPTION 'Replace a command-only restriction by its immutable subject' USING ERRCODE='23514';
    END IF;
    IF TG_OP='INSERT' THEN
        PERFORM FROM webos_identity.account WHERE subject=NEW.subject AND NOT disabled FOR UPDATE;
        IF NOT FOUND THEN RAISE EXCEPTION 'Command-only restriction requires an active account' USING ERRCODE='42501'; END IF;
        RETURN NEW;
    END IF;
    PERFORM FROM webos_identity.account WHERE subject=OLD.subject FOR UPDATE;
    RETURN OLD;
END;
$$;
CREATE TRIGGER lock_command_only_account
    BEFORE INSERT OR UPDATE OR DELETE ON webos_files.command_only_account
    FOR EACH ROW EXECUTE FUNCTION webos_files.lock_release_subject();

CREATE OR REPLACE FUNCTION webos_files.app_released_to(app_id text, account_id text)
RETURNS boolean LANGUAGE plpgsql SET search_path=pg_catalog AS $$
BEGIN
    PERFORM FROM webos_identity.account a WHERE a.subject=account_id AND NOT a.disabled FOR SHARE;
    IF NOT FOUND OR EXISTS (SELECT FROM webos_files.command_only_account c WHERE c.subject=account_id) THEN
        RETURN false;
    END IF;
    PERFORM FROM webos_files.released_app r WHERE r.app=app_id FOR SHARE;
    RETURN FOUND;
END;
$$;

CREATE OR REPLACE FUNCTION webos_files.app_available_to(app_id text, account_id text)
RETURNS boolean LANGUAGE plpgsql SET search_path=pg_catalog AS $$
BEGIN
    IF webos_files.app_released_to(app_id,account_id) THEN RETURN true; END IF;
    PERFORM FROM webos_files.app_preview p JOIN webos_identity.account a USING(subject)
    WHERE (p.subject,p.app)=(account_id,app_id) AND NOT a.disabled FOR SHARE OF a,p;
    RETURN FOUND;
END;
$$;

REVOKE ALL ON FUNCTION webos_files.lock_release_subject() FROM PUBLIC;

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
  AND (registry.enabled IS TRUE OR en.subject IS NOT NULL);

COMMIT;
