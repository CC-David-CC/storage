BEGIN;
CREATE SCHEMA webos_exchange;

-- An accepted revision can be referenced by many deliveries, independently of
-- its path and content digest. The owning home remains part of its identity.
CREATE TABLE webos_exchange.file_revision (
    revision bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    owner_subject text NOT NULL,item uuid NOT NULL,ordinal bigint NOT NULL,
    UNIQUE(owner_subject,item,ordinal),FOREIGN KEY(owner_subject,item,ordinal) REFERENCES webos_files.revision
);
CREATE TABLE webos_exchange.offer (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),channel text NOT NULL,
    sender text NOT NULL REFERENCES webos_identity.subject,recipient text NOT NULL REFERENCES webos_identity.subject,
    request_id uuid NOT NULL,origin bigint NOT NULL REFERENCES webos_exchange.file_revision,
    label text NOT NULL CHECK(label=btrim(label) AND length(label) BETWEEN 1 AND 160),
    issued_at timestamptz NOT NULL DEFAULT clock_timestamp(),UNIQUE(sender,request_id),CHECK(sender<>recipient)
);
CREATE INDEX exchange_recipient ON webos_exchange.offer(channel,recipient,id);
CREATE INDEX exchange_sender ON webos_exchange.offer(channel,sender,id);
CREATE TABLE webos_exchange.payload (
    offer uuid REFERENCES webos_exchange.offer,pos integer CHECK(pos BETWEEN 1 AND 16),
    filename text COLLATE "C" NOT NULL,source bigint NOT NULL REFERENCES webos_exchange.file_revision,
    PRIMARY KEY(offer,pos),UNIQUE(offer,source),UNIQUE(offer,filename)
);
CREATE TABLE webos_exchange.acceptance (
    offer uuid PRIMARY KEY REFERENCES webos_exchange.offer,accepted_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE TABLE webos_exchange.received_file (
    offer uuid REFERENCES webos_exchange.acceptance,pos integer,received bigint NOT NULL UNIQUE REFERENCES webos_exchange.file_revision,
    PRIMARY KEY(offer,pos),FOREIGN KEY(offer,pos) REFERENCES webos_exchange.payload
);
CREATE TABLE webos_exchange.acknowledgement (
    offer uuid PRIMARY KEY REFERENCES webos_exchange.acceptance,
    project_revision bigint NOT NULL REFERENCES webos_exchange.file_revision,
    confirmed_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
ALTER TABLE webos_exchange.file_revision ENABLE ROW LEVEL SECURITY;
ALTER TABLE webos_exchange.offer ENABLE ROW LEVEL SECURITY;
ALTER TABLE webos_exchange.payload ENABLE ROW LEVEL SECURITY;
ALTER TABLE webos_exchange.acceptance ENABLE ROW LEVEL SECURITY;
ALTER TABLE webos_exchange.received_file ENABLE ROW LEVEL SECURITY;
ALTER TABLE webos_exchange.acknowledgement ENABLE ROW LEVEL SECURITY;

CREATE FUNCTION webos_exchange.reference(who text,target uuid,edition bigint) RETURNS bigint
LANGUAGE plpgsql SET search_path=pg_catalog AS $$
DECLARE ref bigint;
BEGIN
    INSERT INTO webos_exchange.file_revision(owner_subject,item,ordinal) VALUES(who,target,edition)
        ON CONFLICT DO NOTHING RETURNING revision INTO ref;
    IF ref IS NULL THEN SELECT revision INTO STRICT ref FROM webos_exchange.file_revision
        WHERE (owner_subject,item,ordinal)=(who,target,edition); END IF;
    RETURN ref;
END;
$$;
CREATE VIEW webos_exchange.revision_info AS
    SELECT f.revision,r.subject,r.id,r.ordinal,r.id::text||'.'||r.ordinal::text AS token,r.digest,octet_length(c.bytes) AS size
    FROM webos_exchange.file_revision f JOIN webos_files.revision r ON (r.subject,r.id,r.ordinal)=(f.owner_subject,f.item,f.ordinal)
    JOIN webos_files.content c USING(digest);

-- These internal functions have no runtime grants. Each participating app
-- supplies the fixed channel and checks entitlement to its own project.
CREATE FUNCTION webos_exchange.manifest(target uuid) RETURNS jsonb
LANGUAGE sql STABLE SET search_path=pg_catalog AS $$
    SELECT jsonb_build_object('id',o.id,'channel',o.channel,'sender',o.sender,'recipient',o.recipient,'label',o.label,
        'originRevision',origin.token,'files',(SELECT jsonb_agg(jsonb_build_object('name',p.filename,'sourceRevision',r.token,
        'sha256',r.digest,'size',r.size) ORDER BY p.pos) FROM webos_exchange.payload p JOIN webos_exchange.revision_info r
        ON r.revision=p.source WHERE p.offer=o.id))
    FROM webos_exchange.offer o JOIN webos_exchange.revision_info origin ON origin.revision=o.origin WHERE o.id=target
$$;
CREATE FUNCTION webos_exchange.receipt(target uuid) RETURNS jsonb
LANGUAGE sql STABLE SET search_path=pg_catalog AS $$
    SELECT m.data||jsonb_build_object('manifestSHA256',encode(sha256(convert_to(m.data::text,'UTF8')),'hex'),
        'issuedAt',o.issued_at,'acceptedAt',a.accepted_at,'confirmedAt',ack.confirmed_at,
        'acceptedFiles',coalesce((SELECT jsonb_agg(jsonb_build_object('name',p.filename,'acceptedRevision',r.token,'sha256',r.digest)
            ORDER BY f.pos) FROM webos_exchange.received_file f JOIN webos_exchange.payload p USING(offer,pos)
            JOIN webos_exchange.revision_info r ON r.revision=f.received WHERE f.offer=o.id),'[]'),
        'reviewRevision',book.token,'reviewSHA256',book.digest)
    FROM webos_exchange.offer o CROSS JOIN LATERAL (SELECT webos_exchange.manifest(o.id) AS data) m
    LEFT JOIN webos_exchange.acceptance a ON a.offer=o.id LEFT JOIN webos_exchange.acknowledgement ack ON ack.offer=o.id
    LEFT JOIN webos_exchange.revision_info book ON book.revision=ack.project_revision WHERE o.id=target
$$;
CREATE FUNCTION webos_exchange.current_reference(who text,names text[],edition text) RETURNS bigint
LANGUAGE plpgsql SET search_path=pg_catalog AS $$
DECLARE f record;
BEGIN
    IF who IS DISTINCT FROM webos_files.actor_for('read') THEN RAISE EXCEPTION 'Owner required' USING ERRCODE='42501'; END IF;
    SELECT * INTO STRICT f FROM webos_files.file_info(names);
    IF edition IS DISTINCT FROM f.id::text||'.'||f.ordinal::text THEN RAISE EXCEPTION 'Selected file changed' USING ERRCODE='WF409'; END IF;
    RETURN webos_exchange.reference(who,f.id,f.ordinal);
END;
$$;
CREATE FUNCTION webos_exchange.issue(app text,nonce uuid,address text,title text,book text[],book_edition text,files jsonb) RETURNS jsonb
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
            FROM webos_exchange.payload p1 JOIN webos_exchange.revision_info r ON r.revision=p1.source WHERE p1.offer=existing.id;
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
CREATE FUNCTION webos_exchange.addressed(app text,target uuid,expected text) RETURNS webos_exchange.offer
LANGUAGE plpgsql SET search_path=pg_catalog AS $$
DECLARE who text:=webos_files.actor_for('read'); o webos_exchange.offer%ROWTYPE;
BEGIN
    SELECT * INTO o FROM webos_exchange.offer WHERE channel=app AND id=target AND recipient=who FOR UPDATE;
    IF NOT FOUND THEN RAISE EXCEPTION 'Addressed delivery unavailable' USING ERRCODE='42501'; END IF;
    IF expected IS DISTINCT FROM encode(sha256(convert_to(webos_exchange.manifest(target)::text,'UTF8')),'hex') THEN
        RAISE EXCEPTION 'Delivery manifest differs' USING ERRCODE='WF409'; END IF;
    RETURN o;
END;
$$;
CREATE FUNCTION webos_exchange.receive(app text,target uuid,expected text,folder text[]) RETURNS jsonb
LANGUAGE plpgsql SET search_path=pg_catalog AS $$
DECLARE who text:=webos_files.actor_for('create'); o webos_exchange.offer%ROWTYPE; p record; saved record;
BEGIN
    PERFORM pg_advisory_xact_lock(4831,0);
    o:=webos_exchange.addressed(app,target,expected);
    IF EXISTS(SELECT FROM webos_exchange.acceptance WHERE offer=target) THEN RETURN webos_exchange.receipt(target); END IF;
    INSERT INTO webos_exchange.acceptance(offer) VALUES(target);
    FOR p IN SELECT payload.pos,payload.filename,r.digest FROM webos_exchange.payload payload JOIN webos_exchange.revision_info r
        ON r.revision=payload.source WHERE payload.offer=target ORDER BY payload.pos LOOP
        SELECT f.* INTO STRICT saved FROM webos_files.content c,
            LATERAL webos_files.accept_file(folder||p.filename,NULL,c.bytes,p.digest,NULL) f WHERE c.digest=p.digest;
        INSERT INTO webos_exchange.received_file VALUES(target,p.pos,webos_exchange.reference(who,saved.id,saved.ordinal));
    END LOOP;
    RETURN webos_exchange.receipt(target);
END;
$$;
CREATE FUNCTION webos_exchange.confirm(app text,target uuid,expected text,book text[],edition text) RETURNS jsonb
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
        INSERT INTO webos_exchange.acknowledgement(offer,project_revision) VALUES(target,webos_exchange.current_reference(who,book,edition));
    END IF;
    RETURN webos_exchange.receipt(target);
END;
$$;
CREATE FUNCTION webos_exchange.list_receipts(app text,after_id uuid) RETURNS SETOF jsonb
LANGUAGE plpgsql SET search_path=pg_catalog AS $$
DECLARE who text:=webos_files.actor_for('read');
BEGIN
    RETURN QUERY SELECT webos_exchange.receipt(o.id) FROM webos_exchange.offer o
        WHERE o.channel=app AND who IN (o.sender,o.recipient) AND (after_id IS NULL OR o.id>after_id) ORDER BY o.id LIMIT 51;
END;
$$;
REVOKE ALL ON SCHEMA webos_exchange FROM PUBLIC;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA webos_exchange FROM PUBLIC;
COMMIT;
