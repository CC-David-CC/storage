BEGIN;
CREATE TABLE webos_files.admission_authority (
    singleton boolean PRIMARY KEY REFERENCES webos_files.admission_checkpoint(singleton) CHECK(singleton),
    epoch uuid NOT NULL UNIQUE
);
CREATE TABLE webos_files.admission_limits (
    singleton boolean PRIMARY KEY CHECK(singleton),
    challenge_capacity integer NOT NULL CHECK(challenge_capacity BETWEEN 1 AND 1024),
    owner_slots integer NOT NULL CHECK(owner_slots BETWEEN 1 AND 8),
    shared_slots integer NOT NULL CHECK(shared_slots BETWEEN owner_slots AND 32),
    owner_bytes bigint NOT NULL CHECK(owner_bytes BETWEEN 1 AND 1099511627776),
    shared_bytes bigint NOT NULL CHECK(shared_bytes BETWEEN owner_bytes AND 1099511627776),
    per_use bigint NOT NULL CHECK(per_use BETWEEN 1 AND 1073741824)
);
INSERT INTO webos_files.admission_limits VALUES(true,128,8,16,53687091200,214748364800,201326592);
-- A legacy reservation contains no session fact. It still counts until expiry.
CREATE TABLE webos_files.transfer_session (
    id text PRIMARY KEY REFERENCES webos_files.active_transfer ON DELETE CASCADE,
    sid uuid NOT NULL
);
ALTER TABLE webos_files.transfer_session ENABLE ROW LEVEL SECURITY;

CREATE FUNCTION webos_files.start_empty_admission(tree uuid, token uuid) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
BEGIN
    LOCK TABLE webos_files.admission_checkpoint IN EXCLUSIVE MODE;
    IF EXISTS(TABLE webos_files.admission_checkpoint) OR EXISTS(TABLE webos_files.home)
        OR EXISTS(TABLE webos_files.transfer_day) OR EXISTS(TABLE webos_files.active_transfer)
        OR EXISTS(TABLE webos_files.gateway_challenge) OR EXISTS(TABLE webos_files.spent_grant)
        THEN RAISE EXCEPTION 'Expected an empty admission store'; END IF;
    INSERT INTO webos_files.admission_checkpoint VALUES(true,tree);
    INSERT INTO webos_files.admission_authority VALUES(true,token);
END;
$$;
CREATE FUNCTION webos_files.check_admission() RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
BEGIN
    IF NOT EXISTS(SELECT FROM webos_files.admission_authority WHERE epoch::text=current_setting('webos_files.admission_epoch',true)) THEN
        RAISE EXCEPTION 'Matching admission store required' USING ERRCODE='42501';
    END IF;
END;
$$;
CREATE OR REPLACE FUNCTION webos_files.lock_actor() RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE active_epoch uuid;
BEGIN
    IF EXISTS(TABLE webos_files.admission_authority) THEN PERFORM webos_files.check_admission(); END IF;
    SELECT epoch INTO active_epoch FROM webos_files.tree_authority WHERE singleton;
    IF FOUND AND active_epoch::text IS DISTINCT FROM current_setting('webos_files.tree_epoch',true) THEN
        RAISE EXCEPTION 'Matching Files tree storage required' USING ERRCODE='42501';
    END IF;
    RETURN webos_files.lock_identity_actor();
END;
$$;
CREATE FUNCTION webos_files.issue_challenge(ticket text, thumb text, digest text) RETURNS bigint
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE instant bigint; capacity integer;
BEGIN
    PERFORM webos_files.check_admission();
    PERFORM pg_advisory_xact_lock(4833,1);
    instant := floor(extract(epoch FROM clock_timestamp()));
    SELECT challenge_capacity INTO STRICT capacity FROM webos_files.admission_limits;
    DELETE FROM webos_files.gateway_challenge WHERE expires<=instant;
    DELETE FROM webos_files.spent_grant WHERE expires<=instant;
    IF (SELECT count(*) FROM webos_files.gateway_challenge)>=capacity
       OR (SELECT count(*) FROM webos_files.gateway_challenge WHERE key_thumb=thumb)>=8 THEN
        RAISE EXCEPTION 'Gateway challenge capacity reached' USING ERRCODE='42501';
    END IF;
    INSERT INTO webos_files.gateway_challenge VALUES(ticket,thumb,digest,instant+60);
    RETURN instant+60;
END;
$$;
CREATE FUNCTION webos_files.spend_grant(ticket text, digest text, grant_id text, deadline bigint, proof_deadline bigint)
RETURNS bigint LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE instant bigint; thumb text;
BEGIN
    PERFORM webos_files.check_admission();
    PERFORM webos_files.lock_actor();
    PERFORM pg_advisory_xact_lock(4833,1);
    instant := floor(extract(epoch FROM clock_timestamp()));
    IF deadline IS NULL OR proof_deadline IS NULL OR least(deadline,proof_deadline)<=instant
       OR greatest(deadline,proof_deadline)>instant+35 THEN
        RAISE EXCEPTION 'Expired or invalid gateway proof' USING ERRCODE='42501'; END IF;
    -- Canonical RFC 7638 P-256 thumbprint, using the key of the verified session.
    thumb := rtrim(translate(encode(sha256(convert_to(format('{"crv":"P-256","kty":"EC","x":"%s","y":"%s"}',
           current_setting('webos_files.key_x'),current_setting('webos_files.key_y')),'UTF8')),'base64'),'+/','-_'),'=');
    DELETE FROM webos_files.gateway_challenge WHERE nonce=ticket AND key_thumb=thumb AND request_sha=digest AND expires>instant;
    IF NOT FOUND THEN RAISE EXCEPTION 'Unusable gateway challenge' USING ERRCODE='42501'; END IF;
    DELETE FROM webos_files.spent_grant WHERE expires<=instant;
    IF EXISTS(SELECT FROM webos_files.spent_grant WHERE id=grant_id) OR (SELECT count(*) FROM webos_files.spent_grant)>=4096 THEN
        RAISE EXCEPTION 'Gateway grant already used or capacity reached' USING ERRCODE='42501';
    END IF;
    INSERT INTO webos_files.spent_grant VALUES(grant_id,deadline);
    RETURN instant;
END;
$$;
-- Caller holds the transfer writer lock. The shared total is derived on admission.
CREATE FUNCTION webos_files.reserve_bytes(actor text, period bigint, amount bigint, cfg webos_files.admission_limits)
RETURNS void LANGUAGE plpgsql SET search_path=pg_catalog AS $$
BEGIN
    IF amount IS NULL OR amount<0 OR amount>cfg.per_use THEN
        RAISE EXCEPTION 'Invalid transfer size' USING ERRCODE='42501'; END IF;
    IF (SELECT coalesce(sum(bytes),0)+amount>cfg.shared_bytes OR
               coalesce(sum(bytes) FILTER(WHERE subject=actor),0)+amount>cfg.owner_bytes
        FROM webos_files.transfer_usage WHERE day=period) THEN
        RAISE EXCEPTION 'Daily transfer allowance reached' USING ERRCODE='WF429'; END IF;
    INSERT INTO webos_files.transfer_day VALUES(period) ON CONFLICT DO NOTHING;
    INSERT INTO webos_files.transfer_usage AS u VALUES(period,actor,amount)
        ON CONFLICT(day,subject) DO UPDATE SET bytes=u.bytes+excluded.bytes;
END;
$$;
CREATE FUNCTION webos_files.begin_transfer(ticket text, amount bigint, deadline bigint) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE actor text; session_id uuid; instant bigint; period bigint; cfg webos_files.admission_limits;
BEGIN
    PERFORM webos_files.check_admission();
    actor := webos_files.lock_actor();
    session_id := current_setting('webos_files.session')::uuid;
    PERFORM pg_advisory_xact_lock(4833,2);
    instant := floor(extract(epoch FROM clock_timestamp()));
    period := instant / 86400;
    IF deadline IS NULL OR deadline<=instant OR deadline>instant+900
        OR deadline>(SELECT s.deadline FROM webos_identity.registered_session s WHERE s.sid=session_id) THEN
        RAISE EXCEPTION 'Invalid transfer deadline' USING ERRCODE='42501'; END IF;
    SELECT * INTO STRICT cfg FROM webos_files.admission_limits;
    DELETE FROM webos_files.active_transfer WHERE expires<=instant;
    DELETE FROM webos_files.transfer_usage u WHERE u.day<period-7 AND NOT EXISTS(
        SELECT FROM webos_files.active_transfer a WHERE a.subject=u.subject AND a.day=u.day);
    DELETE FROM webos_files.transfer_day d WHERE d.day<period-7 AND NOT EXISTS(
        SELECT FROM webos_files.transfer_usage u WHERE u.day=d.day);
    IF (SELECT count(*)>=cfg.shared_slots OR count(*) FILTER(WHERE subject=actor)>=cfg.owner_slots FROM webos_files.active_transfer) THEN
        RAISE EXCEPTION 'Concurrent transfer allowance reached' USING ERRCODE='WF429'; END IF;
    PERFORM webos_files.reserve_bytes(actor,period,amount,cfg);
    INSERT INTO webos_files.active_transfer VALUES(ticket,actor,period,amount,deadline);
    INSERT INTO webos_files.transfer_session VALUES(ticket,session_id);
END;
$$;
CREATE FUNCTION webos_files.extend_transfer(ticket text, amount bigint) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE actor text; slot webos_files.active_transfer; cfg webos_files.admission_limits;
BEGIN
    PERFORM webos_files.check_admission();
    actor := webos_files.lock_actor();
    PERFORM pg_advisory_xact_lock(4833,2);
    SELECT * INTO STRICT cfg FROM webos_files.admission_limits;
    SELECT a.* INTO slot FROM webos_files.active_transfer a JOIN webos_files.transfer_session s USING(id)
        WHERE a.id=ticket AND a.subject=actor AND s.sid=current_setting('webos_files.session')::uuid;
    IF NOT FOUND OR slot.expires<=extract(epoch FROM clock_timestamp()) OR amount IS NULL OR amount<0 OR amount>cfg.per_use-slot.reserved THEN
        RAISE EXCEPTION 'Expired or oversized transfer' USING ERRCODE='42501'; END IF;
    PERFORM webos_files.reserve_bytes(actor,slot.day,amount,cfg);
    UPDATE webos_files.active_transfer SET reserved=reserved+amount WHERE id=ticket;
END;
$$;
CREATE FUNCTION webos_files.finish_transfer(ticket text) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
BEGIN
    PERFORM webos_files.check_admission();
    PERFORM pg_advisory_xact_lock(4833,2);
    -- Release this exact admitted slot even after logout. Usage remains charged.
    DELETE FROM webos_files.active_transfer a USING webos_files.transfer_session s
     WHERE a.id=ticket AND s.id=a.id AND a.subject=current_setting('webos_files.subject',true)
       AND s.sid=nullif(current_setting('webos_files.session',true),'')::uuid;
END;
$$;
REVOKE ALL ON FUNCTION webos_files.start_empty_admission(uuid,uuid),webos_files.check_admission(),
 webos_files.issue_challenge(text,text,text),webos_files.spend_grant(text,text,text,bigint,bigint),
 webos_files.reserve_bytes(text,bigint,bigint,webos_files.admission_limits),
 webos_files.begin_transfer(text,bigint,bigint),webos_files.extend_transfer(text,bigint),webos_files.finish_transfer(text) FROM PUBLIC;
COMMIT;
