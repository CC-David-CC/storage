BEGIN;

CREATE TABLE webos_files.retirement (
    subject text PRIMARY KEY REFERENCES webos_identity.subject,
    finished_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
ALTER TABLE webos_files.retirement ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON TABLE webos_files.retirement FROM PUBLIC;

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
            -- A project whose private editions cannot be classified cannot
            -- certify Files completion, even with one valid retained receipt.
            IF cleanup.edition_function IS NULL AND (entry.apps IS NOT NULL
                OR (NOT entry.archived AND entry.project IS NOT NULL)) THEN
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
                ELSIF entry.apps IS NULL AND entry.project IS NULL THEN
                    -- Addressed deliveries pin exact opaque editions. Other
                    -- revisions of that file follow the owner's lifetime.
                    WITH pruned AS (
                        DELETE FROM webos_files.revision r
                        WHERE (r.subject,r.id)=(owner_id,entry.id) AND r.codec IS NULL
                          AND NOT EXISTS(SELECT FROM webos_exchange.file_revision f
                              WHERE (f.owner_subject,f.item,f.ordinal)=(r.subject,r.id,r.ordinal))
                        RETURNING r.opaque_digest
                    )
                    SELECT array_agg(DISTINCT p.opaque_digest) INTO blobs FROM pruned p;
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
    IF deferred=0 THEN
        INSERT INTO webos_files.retirement(subject) VALUES(owner_id) ON CONFLICT DO NOTHING;
    END IF;
    RETURN jsonb_build_object('removed',removed,'directories',directories,'content',contents,
                              'preserved',preserved,'deferred',deferred);
END;
$$;

COMMIT;
