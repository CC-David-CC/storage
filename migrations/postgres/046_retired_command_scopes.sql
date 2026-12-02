BEGIN;

-- Some Team grants authorize a specific command and its receipt. They do not
-- grant the whole project or keep its latest private working edition.
ALTER TABLE webos_files.private_project_cleanup
    ADD COLUMN capture_full_project boolean NOT NULL DEFAULT true,
    ADD CHECK (capture_full_project OR edition_function IS NOT NULL);

CREATE OR REPLACE FUNCTION webos_teams.capture_retired_projects() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog AS $$
BEGIN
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
      AND NOT EXISTS(SELECT FROM webos_files.private_project_cleanup c WHERE c.app=p.kind AND NOT c.capture_full_project)
      -- A design grant covers only shareable editions. The latest survey can,
      -- for example, have private answers that ended the team's access.
      AND NOT EXISTS(
          SELECT FROM webos_teams.shared_document s WHERE (s.business,s.project)=(p.business,p.project)
            AND s.document_key IS DISTINCT FROM webos_teams.native_key(p.kind,p.owner_subject,p.item,e.ordinal)
      )
    ORDER BY p.business,p.project
    ON CONFLICT (business,project) DO NOTHING;
    RETURN NULL;
END;
$$;

CREATE OR REPLACE FUNCTION webos_credit.purge_retired_files(owner_id text) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE entry record; cleanup webos_files.private_project_cleanup; trim record;
    protected bigint[]; native_receipts bigint[]; blobs text[]; attachments text[];
    pending boolean;
    candidate text; changed integer; removed integer:=0; preserved integer:=0;
    deferred integer:=0; contents integer:=0; directories integer:=0;
BEGIN
    PERFORM pg_advisory_xact_lock(4820,0);
    PERFORM FROM webos_management.am_retiring q JOIN webos_identity.account a USING(subject)
    WHERE a.subject=owner_id AND a.disabled
        AND NOT EXISTS(SELECT FROM webos_management.am_retained r WHERE r.subject=a.subject)
    FOR UPDATE OF a,q;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'Files cleanup requires a disabled retiring account' USING ERRCODE='42501';
    END IF;
    PERFORM pg_advisory_xact_lock(4831,0);

    UPDATE webos_files.home SET enabled=false WHERE subject=owner_id AND enabled;
    DELETE FROM webos_files.home_permission WHERE subject=owner_id;
    INSERT INTO webos_files.retired_home
        SELECT subject FROM webos_files.home WHERE subject=owner_id ON CONFLICT DO NOTHING;
    DELETE FROM webos_files.word_report WHERE subject=owner_id;

    FOR entry IN
        SELECT i.id, editions.apps, p.business, p.project, archived.project IS NOT NULL AS archived,
               EXISTS(SELECT FROM webos_exchange.file_revision f WHERE (f.owner_subject,f.item)=(i.subject,i.id)) AS referenced
        FROM webos_files.item i LEFT JOIN webos_teams.project p ON (p.owner_subject,p.item)=(i.subject,i.id)
        LEFT JOIN webos_teams.retired_project archived USING(business,project)
        CROSS JOIN LATERAL (
            SELECT array_agg(app ORDER BY app) AS apps FROM (
                SELECT c.app FROM webos_files.revision r JOIN webos_files.project_codec c USING(codec)
                WHERE (r.subject,r.id)=(i.subject,i.id)
                UNION
                SELECT v.app FROM webos_files.preview_item v WHERE (v.subject,v.id)=(i.subject,i.id)
            ) matched
        ) editions
        WHERE i.subject=owner_id AND NOT i.directory ORDER BY i.id
    LOOP
        SELECT * INTO cleanup FROM webos_files.private_project_cleanup
        WHERE app=entry.apps[1] AND cardinality(entry.apps)=1;
        native_receipts:='{}';
        IF cleanup.receipt_editions IS NOT NULL THEN
            EXECUTE format('SELECT ARRAY(SELECT DISTINCT ordinal FROM %s WHERE subject=$1 AND item=$2)',
                           cleanup.receipt_editions)
                INTO native_receipts USING owner_id,entry.id;
        END IF;
        blobs:=NULL;
        pending:=false;
        IF entry.referenced OR cardinality(native_receipts)>0 OR (entry.project IS NOT NULL AND (
            cleanup.capture_full_project IS DISTINCT FROM false OR entry.archived OR EXISTS(
                SELECT FROM webos_teams.working_copy w WHERE (w.business,w.project)=(entry.business,entry.project)
            )
        )) THEN
            IF NOT entry.archived AND entry.project IS NOT NULL AND cleanup.edition_function IS NULL THEN
                deferred:=deferred+1;
                CONTINUE;
            END IF;
            BEGIN
                IF cleanup.edition_function IS NOT NULL THEN
                    SELECT coalesce(array_agg(ordinal),'{}') INTO protected FROM (
                        SELECT f.ordinal FROM webos_exchange.file_revision f WHERE (f.owner_subject,f.item)=(owner_id,entry.id)
                        UNION
                        SELECT w.base_ordinal FROM webos_teams.working_copy w WHERE (w.business,w.project)=(entry.business,entry.project)
                    ) keep;
                    protected:=protected||native_receipts;
                    EXECUTE format('SELECT * FROM %I.%I($1,$2,$3)',cleanup.function_schema,cleanup.edition_function)
                        INTO STRICT trim USING owner_id,entry.id,protected;
                    pending:=trim.pending;
                    IF trim.ordinals && protected THEN
                        RAISE EXCEPTION 'Cleanup selected an edition still in use' USING ERRCODE='23503';
                    END IF;
                    SELECT array_agg(DISTINCT r.opaque_digest) FILTER (WHERE r.opaque_digest IS NOT NULL) INTO blobs
                    FROM webos_files.revision r WHERE (r.subject,r.id)=(owner_id,entry.id) AND r.ordinal=ANY(trim.ordinals);
                    blobs:=blobs||trim.attachments;
                    DELETE FROM webos_files.revision r WHERE (r.subject,r.id)=(owner_id,entry.id) AND r.ordinal=ANY(trim.ordinals);
                END IF;
                DELETE FROM webos_files.app_project WHERE (subject,id)=(owner_id,entry.id);
                DELETE FROM webos_files.location WHERE (subject,id)=(owner_id,entry.id);
            EXCEPTION WHEN foreign_key_violation THEN
                deferred:=deferred+1;
                CONTINUE;
            END;
            IF pending THEN
                deferred:=deferred+1;
            ELSE
                preserved:=preserved+1;
            END IF;
        ELSE
            IF entry.apps IS NOT NULL AND cleanup.app IS NULL THEN
                deferred:=deferred+1;
                CONTINUE;
            END IF;
            BEGIN
                SELECT array_agg(DISTINCT r.opaque_digest) FILTER (WHERE r.opaque_digest IS NOT NULL) INTO blobs
                FROM webos_files.revision r WHERE (r.subject,r.id)=(owner_id,entry.id);
                -- Command-only bindings with no retained record can be retired
                -- along with the private project and their subordinate grants.
                IF entry.project IS NOT NULL THEN
                    DELETE FROM webos_teams.project WHERE (business,project)=(entry.business,entry.project);
                END IF;
                IF cleanup.app IS NOT NULL THEN
                    EXECUTE format('SELECT %I.%I($1,$2)',cleanup.function_schema,cleanup.function_name)
                        INTO attachments USING owner_id,entry.id;
                    blobs:=blobs||attachments;
                END IF;
                DELETE FROM webos_files.app_project WHERE (subject,id)=(owner_id,entry.id);
                DELETE FROM webos_files.location WHERE (subject,id)=(owner_id,entry.id);
                DELETE FROM webos_files.preview_item WHERE (subject,id)=(owner_id,entry.id);
                DELETE FROM webos_files.versioned_item WHERE (subject,id)=(owner_id,entry.id);
                DELETE FROM webos_teams.working_copy WHERE (worker,item)=(owner_id,entry.id);
                DELETE FROM webos_files.revision WHERE (subject,id)=(owner_id,entry.id);
                DELETE FROM webos_files.item WHERE (subject,id)=(owner_id,entry.id);
            EXCEPTION WHEN foreign_key_violation THEN
                deferred:=deferred+1;
                CONTINUE;
            END;
            removed:=removed+1;
        END IF;
        FOR candidate IN SELECT DISTINCT digest FROM unnest(blobs) AS d(digest) WHERE digest IS NOT NULL LOOP
            BEGIN
                DELETE FROM webos_files.content WHERE digest=candidate;
                GET DIAGNOSTICS changed=ROW_COUNT;
                contents:=contents+changed;
            EXCEPTION WHEN foreign_key_violation THEN
                -- Another revision or attachment still uses these bytes.
                NULL;
            END;
        END LOOP;
    END LOOP;

    WITH RECURSIVE needed(id) AS (
        SELECT l.parent FROM webos_files.location l JOIN webos_files.item i USING(subject,id)
            WHERE l.subject=owner_id AND NOT i.directory AND l.parent IS NOT NULL
        UNION
        SELECT l.parent FROM webos_files.location l JOIN needed n USING(id)
            WHERE l.subject=owner_id AND l.parent IS NOT NULL
    )
    DELETE FROM webos_files.location l USING webos_files.item i
    WHERE (l.subject,l.id)=(i.subject,i.id) AND l.subject=owner_id AND i.directory
        AND NOT EXISTS(SELECT FROM needed n WHERE n.id=l.id);
    DELETE FROM webos_files.item i WHERE i.subject=owner_id AND i.directory
        AND NOT EXISTS(SELECT FROM webos_files.location l WHERE (l.subject,l.id)=(i.subject,i.id));
    GET DIAGNOSTICS directories=ROW_COUNT;
    RETURN jsonb_build_object('removed',removed,'directories',directories,'content',contents,
                              'preserved',preserved,'deferred',deferred);
END;
$$;

COMMIT;
