BEGIN;

-- The exact revision and attachment key identify an original. Its digest is
-- independent of the recipient, delivery name and position in any one offer.
CREATE TABLE webos_exchange.original (
    source bigint REFERENCES webos_exchange.file_revision,
    key text COLLATE "C" CHECK(char_length(key) BETWEEN 1 AND 384 AND key !~ '[[:cntrl:]]'),
    digest text NOT NULL REFERENCES webos_files.content,
    PRIMARY KEY(source,key)
);
ALTER TABLE webos_exchange.original ENABLE ROW LEVEL SECURITY;
ALTER TABLE webos_exchange.payload ADD COLUMN original_key text COLLATE "C";
ALTER TABLE webos_exchange.payload DROP CONSTRAINT payload_offer_source_key,
    ADD UNIQUE NULLS NOT DISTINCT(offer,source,original_key),
    ADD FOREIGN KEY(source,original_key) REFERENCES webos_exchange.original;

CREATE VIEW webos_exchange.payload_info AS
SELECT p.offer,p.pos,p.filename,p.source,p.original_key,r.token,
       coalesce(o.digest,r.digest) AS digest,coalesce(octet_length(c.bytes),r.size) AS size
FROM webos_exchange.payload p JOIN webos_exchange.revision_info r ON r.revision=p.source
LEFT JOIN webos_exchange.original o ON (o.source,o.key)=(p.source,p.original_key)
LEFT JOIN webos_files.content c ON c.digest=o.digest;

CREATE OR REPLACE FUNCTION webos_exchange.manifest(target uuid) RETURNS jsonb
LANGUAGE sql STABLE SET search_path=pg_catalog AS $$
    SELECT jsonb_build_object('id',o.id,'channel',o.channel,'sender',o.sender,'recipient',o.recipient,'label',o.label,
        'originRevision',origin.token,'files',(SELECT jsonb_agg(
            jsonb_build_object('name',p.filename,'sourceRevision',p.token,'sha256',p.digest,'size',p.size) ||
            CASE WHEN p.original_key IS NULL THEN '{}'::jsonb ELSE jsonb_build_object('attachmentKey',p.original_key) END
            ORDER BY p.pos) FROM webos_exchange.payload_info p WHERE p.offer=o.id))
    FROM webos_exchange.offer o JOIN webos_exchange.revision_info origin ON origin.revision=o.origin WHERE o.id=target
$$;

CREATE FUNCTION webos_exchange.catalog_reference(selected text,who text,target uuid,expected text) RETURNS bigint
LANGUAGE plpgsql SET search_path=pg_catalog AS $$
DECLARE p webos_files.current_app_project;
BEGIN
    IF who IS DISTINCT FROM webos_files.require_app_project(selected,'read') THEN
        RAISE EXCEPTION 'Project owner required' USING ERRCODE='42501';
    END IF;
    SELECT * INTO p FROM webos_files.current_app_project a WHERE (a.subject,a.id,a.codec)=(who,target,selected);
    IF NOT FOUND THEN RAISE EXCEPTION 'Project unavailable' USING ERRCODE='WF404'; END IF;
    IF expected IS DISTINCT FROM p.id::text||'.'||p.ordinal THEN
        RAISE EXCEPTION 'Selected project changed' USING ERRCODE='WF409';
    END IF;
    RETURN webos_exchange.reference(who,p.id,p.ordinal);
END;
$$;

-- The caller is an app-owned SECURITY DEFINER wrapper. It resolves every
-- selected key to a real original in this accepted project before calling.
CREATE FUNCTION webos_exchange.issue_originals(app text,selected text,nonce uuid,address text,title text,book uuid,edition text,
    files jsonb) RETURNS jsonb
LANGUAGE plpgsql SET search_path=pg_catalog AS $$
DECLARE who text:=webos_files.actor_for('read'); existing webos_exchange.offer%ROWTYPE; origin bigint; target uuid;
    p record; requested jsonb; stored jsonb;
BEGIN
    IF jsonb_typeof(files) IS DISTINCT FROM 'array' OR jsonb_array_length(files) NOT BETWEEN 1 AND 16
        OR address IS NULL OR address=who OR title IS NULL OR nonce IS NULL THEN
        RAISE EXCEPTION 'Expected recipient, title and selected originals' USING ERRCODE='22023';
    END IF;
    PERFORM pg_advisory_xact_lock(4831,0);
    SELECT * INTO existing FROM webos_exchange.offer WHERE sender=who AND request_id=nonce;
    IF FOUND THEN
        SELECT jsonb_agg(jsonb_build_array(x.v->>'key',x.v->>'name',x.v->>'digest') ORDER BY x.n) INTO requested
            FROM jsonb_array_elements(files) WITH ORDINALITY x(v,n);
        SELECT jsonb_agg(jsonb_build_array(p1.original_key,p1.filename,p1.digest) ORDER BY p1.pos) INTO stored
            FROM webos_exchange.payload_info p1 WHERE p1.offer=existing.id;
        IF (existing.channel,existing.recipient,existing.label) IS DISTINCT FROM (app,address,title) OR requested IS DISTINCT FROM stored OR
            (SELECT (r.id,r.token) IS DISTINCT FROM (book,edition) FROM webos_exchange.revision_info r WHERE r.revision=existing.origin)
        THEN RAISE EXCEPTION 'Offer request already used' USING ERRCODE='WF409'; END IF;
        RETURN webos_exchange.receipt(existing.id);
    END IF;
    PERFORM FROM webos_identity.account a WHERE a.subject=address AND NOT a.disabled FOR SHARE;
    IF NOT FOUND THEN RAISE EXCEPTION 'Recipient unavailable' USING ERRCODE='42501'; END IF;
    origin:=webos_exchange.catalog_reference(selected,who,book,edition);
    INSERT INTO webos_exchange.offer(channel,sender,recipient,request_id,origin,label)
        VALUES(app,who,address,nonce,origin,title) RETURNING id INTO target;
    FOR p IN SELECT v->>'key' AS key,v->>'name' AS name,v->>'digest' AS digest,n
             FROM jsonb_array_elements(files) WITH ORDINALITY x(v,n) LOOP
        IF p.key IS NULL OR p.digest IS NULL OR p.name IS NULL OR octet_length(p.name) NOT BETWEEN 1 AND 255 OR
           left(p.name,1)='.' OR p.name ~ '[[:cntrl:]/%?#]' OR strpos(p.name,chr(92))<>0 THEN
            RAISE EXCEPTION 'Invalid original filename' USING ERRCODE='22023';
        END IF;
        INSERT INTO webos_exchange.original VALUES(origin,p.key,p.digest) ON CONFLICT DO NOTHING;
        IF NOT EXISTS(SELECT FROM webos_exchange.original o WHERE (o.source,o.key,o.digest)=(origin,p.key,p.digest)) THEN
            RAISE EXCEPTION 'An accepted original cannot change' USING ERRCODE='WF409';
        END IF;
        INSERT INTO webos_exchange.payload(offer,pos,filename,source,original_key) VALUES(target,p.n,p.name,origin,p.key);
    END LOOP;
    RETURN webos_exchange.receipt(target);
END;
$$;

CREATE FUNCTION webos_exchange.accept_originals(app text,target uuid,expected text) RETURNS jsonb
LANGUAGE plpgsql SET search_path=pg_catalog AS $$
BEGIN
    PERFORM webos_files.actor_for('create');
    PERFORM webos_exchange.addressed(app,target,expected);
    IF NOT EXISTS(SELECT FROM webos_exchange.payload WHERE offer=target AND original_key IS NOT NULL) THEN
        RAISE EXCEPTION 'Select a delivery of project originals' USING ERRCODE='22023';
    END IF;
    INSERT INTO webos_exchange.acceptance(offer) VALUES(target) ON CONFLICT DO NOTHING;
    RETURN webos_exchange.receipt(target);
END;
$$;

CREATE FUNCTION webos_exchange.read_original(app text,target uuid,expected text,attachment_position integer)
RETURNS TABLE(filename text,digest text,body bytea)
LANGUAGE plpgsql SET search_path=pg_catalog AS $$
BEGIN
    PERFORM webos_exchange.addressed(app,target,expected);
    IF NOT EXISTS(SELECT FROM webos_exchange.acceptance WHERE offer=target) THEN
        RAISE EXCEPTION 'Accept the delivery before reading its originals' USING ERRCODE='WF409';
    END IF;
    RETURN QUERY SELECT p.filename,p.digest,c.bytes FROM webos_exchange.payload_info p
        JOIN webos_files.content c ON c.digest=p.digest
        WHERE (p.offer,p.pos)=(target,attachment_position) AND p.original_key IS NOT NULL;
    IF NOT FOUND THEN RAISE EXCEPTION 'Original unavailable' USING ERRCODE='WF404'; END IF;
END;
$$;

CREATE OR REPLACE FUNCTION webos_exchange.issue(app text,nonce uuid,address text,title text,book text[],book_edition text,files jsonb) RETURNS jsonb
LANGUAGE plpgsql SET search_path=pg_catalog AS $$
DECLARE who text:=webos_files.actor_for('read'); existing webos_exchange.offer%ROWTYPE; origin bigint; target uuid;
    p record; names text[]; ref bigint; requested jsonb; stored jsonb;
BEGIN
    IF jsonb_typeof(files) IS DISTINCT FROM 'array' OR jsonb_array_length(files) NOT BETWEEN 1 AND 16
        OR address IS NULL OR address=who OR title IS NULL OR nonce IS NULL THEN
        RAISE EXCEPTION 'Expected recipient, title and selected files' USING ERRCODE='22023'; END IF;
    PERFORM pg_advisory_xact_lock(4831,0);
    SELECT * INTO existing FROM webos_exchange.offer WHERE sender=who AND request_id=nonce;
    IF FOUND THEN
        SELECT jsonb_agg(jsonb_build_array(x.v->'path'->>-1,x.v->>'revision') ORDER BY x.n) INTO requested
            FROM jsonb_array_elements(files) WITH ORDINALITY x(v,n);
        SELECT jsonb_agg(jsonb_build_array(p1.filename,r.token) ORDER BY p1.pos) INTO stored
            FROM webos_exchange.payload p1 JOIN webos_exchange.revision_info r ON r.revision=p1.source WHERE p1.offer=existing.id AND p1.original_key IS NULL;
        IF (existing.channel,existing.recipient,existing.label) IS DISTINCT FROM (app,address,title) OR requested IS DISTINCT FROM stored OR
            (SELECT token FROM webos_exchange.revision_info WHERE revision=existing.origin) IS DISTINCT FROM book_edition THEN
            RAISE EXCEPTION 'Offer request already used' USING ERRCODE='WF409'; END IF;
        RETURN webos_exchange.receipt(existing.id);
    END IF;
    PERFORM FROM webos_identity.account a WHERE a.subject=address AND NOT a.disabled FOR SHARE;
    IF NOT FOUND THEN RAISE EXCEPTION 'Recipient unavailable' USING ERRCODE='42501'; END IF;
    origin:=webos_exchange.current_reference(who,book,book_edition);
    INSERT INTO webos_exchange.offer(channel,sender,recipient,request_id,origin,label) VALUES(app,who,address,nonce,origin,title) RETURNING id INTO target;
    FOR p IN SELECT x.v,x.n FROM jsonb_array_elements(files) WITH ORDINALITY x(v,n) LOOP
        names:=ARRAY(SELECT jsonb_array_elements_text(p.v->'path'));
        ref:=webos_exchange.current_reference(who,names,p.v->>'revision');
        INSERT INTO webos_exchange.payload VALUES(target,p.n,names[cardinality(names)],ref);
    END LOOP;
    RETURN webos_exchange.receipt(target);
END;
$$;
CREATE OR REPLACE FUNCTION webos_exchange.receive(app text,target uuid,expected text,folder text[]) RETURNS jsonb
LANGUAGE plpgsql SET search_path=pg_catalog AS $$
DECLARE who text:=webos_files.actor_for('create'); o webos_exchange.offer%ROWTYPE; p record; saved record;
BEGIN
    PERFORM pg_advisory_xact_lock(4831,0);
    o:=webos_exchange.addressed(app,target,expected);
    IF EXISTS(SELECT FROM webos_exchange.acceptance WHERE offer=target) THEN RETURN webos_exchange.receipt(target); END IF;
    INSERT INTO webos_exchange.acceptance(offer) VALUES(target);
    FOR p IN SELECT v.*,r.subject,r.id,r.ordinal FROM webos_exchange.payload_info v
        JOIN webos_exchange.revision_info r ON r.revision=v.source
        WHERE v.offer=target ORDER BY v.pos LOOP
        SELECT * INTO STRICT saved FROM webos_files.accept_file(folder||p.filename,NULL,
            CASE WHEN p.original_key IS NULL THEN webos_files.revision_bytes(p.subject,p.id,p.ordinal)
                 ELSE (SELECT c.bytes FROM webos_files.content c WHERE c.digest=p.digest) END,p.digest,NULL);
        IF saved.digest IS DISTINCT FROM p.digest THEN
            RAISE EXCEPTION 'Received copy differs from the offered revision' USING ERRCODE='WF409';
        END IF;
        INSERT INTO webos_exchange.received_file VALUES(target,p.pos,webos_exchange.reference(who,saved.id,saved.ordinal));
    END LOOP;
    RETURN webos_exchange.receipt(target);
END;
$$;

CREATE FUNCTION webos_exchange.confirm_review(app text,target uuid,expected text,book text[],catalog_id uuid,selected text,edition text) RETURNS jsonb
LANGUAGE plpgsql SET search_path=pg_catalog AS $$
DECLARE who text:=webos_files.actor_for('read'); o webos_exchange.offer%ROWTYPE; prior text;
BEGIN
    PERFORM pg_advisory_xact_lock(4831,0);
    o:=webos_exchange.addressed(app,target,expected);
    IF NOT EXISTS(SELECT FROM webos_exchange.acceptance WHERE offer=target) THEN
        RAISE EXCEPTION 'Accept delivery before acknowledgement' USING ERRCODE='WF409'; END IF;
    SELECT r.token INTO prior FROM webos_exchange.acknowledgement a JOIN webos_exchange.revision_info r ON r.revision=a.project_revision
        WHERE a.offer=target;
    IF FOUND THEN
        IF prior IS DISTINCT FROM edition THEN RAISE EXCEPTION 'Already acknowledged another edition' USING ERRCODE='WF409'; END IF;
    ELSE
        INSERT INTO webos_exchange.acknowledgement(offer,project_revision) VALUES(target,CASE WHEN catalog_id IS NULL THEN webos_exchange.current_reference(who,book,edition)
                               ELSE webos_exchange.catalog_reference(selected,who,catalog_id,edition) END);
    END IF;
    RETURN webos_exchange.receipt(target);
END;
$$;

CREATE OR REPLACE FUNCTION webos_exchange.confirm(app text,target uuid,expected text,book text[],edition text) RETURNS jsonb
LANGUAGE sql SET search_path=pg_catalog AS $$
    SELECT webos_exchange.confirm_review(app,target,expected,book,NULL,NULL,edition)
$$;

REVOKE ALL ON FUNCTION webos_exchange.catalog_reference(text,text,uuid,text),
    webos_exchange.issue_originals(text,text,uuid,text,text,uuid,text,jsonb),
    webos_exchange.accept_originals(text,uuid,text),webos_exchange.read_original(text,uuid,text,integer),
    webos_exchange.confirm_review(text,uuid,text,text[],uuid,text,text) FROM PUBLIC;
COMMIT;
