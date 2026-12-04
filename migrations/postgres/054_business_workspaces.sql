BEGIN;
CREATE SCHEMA webos_business;
REVOKE ALL ON SCHEMA webos_business FROM PUBLIC;

-- A company owns one shared workspace and one book. Its wallet subject is
-- independent of every sign-in, so creating a company never triggers signup.
CREATE TABLE webos_business.workspace (
    business uuid PRIMARY KEY REFERENCES webos_teams.business,
    book uuid NOT NULL UNIQUE DEFAULT gen_random_uuid(),
    subject text GENERATED ALWAYS AS ('party:'||business::text) STORED UNIQUE REFERENCES webos_identity.subject,
    provisioner text NOT NULL REFERENCES webos_identity.subject,
    created_at timestamptz NOT NULL DEFAULT statement_timestamp()
);
CREATE TABLE webos_business.scope (
    business uuid REFERENCES webos_business.workspace, id uuid NOT NULL, name text NOT NULL,
    PRIMARY KEY (business,id), CHECK (name=btrim(name) AND length(name) BETWEEN 1 AND 120)
);
CREATE TABLE webos_business.ownership (
    business uuid REFERENCES webos_business.workspace, owner text REFERENCES webos_identity.subject,
    since timestamptz NOT NULL, until_at timestamptz,
    PRIMARY KEY(business,owner,since), CHECK (until_at IS NULL OR until_at>=since)
);
CREATE UNIQUE INDEX one_current_ownership ON webos_business.ownership(business,owner) WHERE until_at IS NULL;
CREATE TABLE webos_business.appointment (
    business uuid, scope uuid, person text REFERENCES webos_identity.subject,
    duty text CHECK (duty IN ('manage','work','bookkeep','pay','review')),
    since timestamptz NOT NULL, until_at timestamptz, authorized_by text NOT NULL REFERENCES webos_identity.subject,
    PRIMARY KEY (business,scope,person,duty,since), FOREIGN KEY (business,scope) REFERENCES webos_business.scope,
    CHECK (until_at IS NULL OR until_at>=since)
);
CREATE UNIQUE INDEX one_current_appointment ON webos_business.appointment(business,scope,person,duty) WHERE until_at IS NULL;
CREATE TABLE webos_business.affiliation (
    business uuid REFERENCES webos_business.workspace, person text REFERENCES webos_identity.subject,
    relationship text CHECK(relationship IN ('employee','customer','supplier','resident')),
    since timestamptz NOT NULL, until_at timestamptz,
    PRIMARY KEY(business,person,relationship,since), CHECK(until_at IS NULL OR until_at>=since)
);
CREATE UNIQUE INDEX one_current_affiliation ON webos_business.affiliation(business,person,relationship) WHERE until_at IS NULL;
CREATE TABLE webos_business.invitation (
    id uuid PRIMARY KEY, business uuid NOT NULL REFERENCES webos_business.workspace,
    inviter text NOT NULL REFERENCES webos_identity.subject, recipient text NOT NULL REFERENCES webos_identity.subject,
    kind text NOT NULL CHECK(kind IN ('appointment','affiliation','ownership','successor')), scope uuid, assignment text,
    offered_at timestamptz NOT NULL DEFAULT statement_timestamp(), answered_at timestamptz, accepted boolean,
    withdrawn_at timestamptz, withdrawn_by text REFERENCES webos_identity.subject,
    CHECK (inviter<>recipient), CHECK ((answered_at IS NULL)=(accepted IS NULL)),
    CHECK ((withdrawn_at IS NULL)=(withdrawn_by IS NULL)), CHECK (withdrawn_at IS NULL OR answered_at IS NULL),
    FOREIGN KEY(business,scope) REFERENCES webos_business.scope,
    CHECK (CASE kind WHEN 'appointment' THEN scope IS NOT NULL AND assignment IS NOT NULL AND assignment IN ('manage','work','bookkeep','pay','review')
                     WHEN 'affiliation' THEN scope IS NULL AND assignment IS NOT NULL AND assignment IN ('employee','customer','supplier','resident')
                     ELSE scope IS NULL AND assignment IS NULL END)
);
CREATE TABLE webos_business.selected (
    person text PRIMARY KEY REFERENCES webos_identity.subject, business uuid NOT NULL REFERENCES webos_business.workspace
);
CREATE TABLE webos_business.opening_statement (
    book uuid PRIMARY KEY REFERENCES webos_business.workspace(book), currency text NOT NULL CHECK (currency ~ '^[A-Z]{3}$'),
    calendar_name text NOT NULL CHECK (calendar_name=btrim(calendar_name) AND length(calendar_name) BETWEEN 1 AND 80),
    effective date NOT NULL, entered_by text NOT NULL REFERENCES webos_identity.subject, entered_name text NOT NULL,
    charge_reference text NOT NULL UNIQUE REFERENCES webos_ledger.operations(reference) DEFERRABLE INITIALLY DEFERRED,
    entered_at timestamptz NOT NULL DEFAULT statement_timestamp()
);
CREATE TABLE webos_business.opening_line (
    book uuid REFERENCES webos_business.opening_statement, ordinal integer CHECK(ordinal>0),
    account text NOT NULL CHECK(account=btrim(account) AND length(account) BETWEEN 1 AND 120),
    amount numeric(24,6) NOT NULL CHECK(amount<>0),
    PRIMARY KEY(book,ordinal), UNIQUE(book,account)
);
CREATE TABLE webos_business.command_receipt (
    actor text REFERENCES webos_identity.subject, reference uuid, business uuid NOT NULL REFERENCES webos_business.workspace,
    request jsonb NOT NULL, accepted_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    PRIMARY KEY(actor,reference)
);

CREATE FUNCTION webos_business.session_actor(person text,sid uuid) RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
BEGIN
    PERFORM FROM webos_identity.account a JOIN webos_identity.registered_session s USING(subject)
      WHERE a.subject=person AND s.sid=session_actor.sid AND NOT a.disabled AND s.account_generation=a.generation
        AND s.deadline>floor(extract(epoch FROM clock_timestamp())) FOR SHARE OF a,s;
    IF NOT FOUND OR webos_credit.recovery_status(person)='expired' THEN
        RAISE EXCEPTION 'Sign in to use business workspaces.' USING ERRCODE='42501'; END IF;
    RETURN person;
END $$;

CREATE FUNCTION webos_business.owns(b uuid,who text) RETURNS boolean
LANGUAGE sql STABLE SET search_path=pg_catalog AS $$
    SELECT EXISTS (SELECT FROM webos_business.ownership WHERE business=b AND owner=who AND until_at IS NULL)
$$;
CREATE FUNCTION webos_business.allowed(b uuid,s uuid,who text,what text) RETURNS boolean
LANGUAGE sql STABLE SET search_path=pg_catalog AS $$
    SELECT EXISTS (SELECT FROM webos_business.appointment WHERE business=b AND scope IN (s,b)
                   AND person=who AND duty=what AND until_at IS NULL)
$$;
CREATE FUNCTION webos_business.participates(b uuid,who text) RETURNS boolean
LANGUAGE sql STABLE SET search_path=pg_catalog AS $$
    SELECT webos_business.owns(b,who) OR EXISTS (SELECT FROM webos_business.appointment
        WHERE business=b AND person=who AND until_at IS NULL) OR EXISTS (SELECT FROM webos_business.affiliation
        WHERE business=b AND person=who AND until_at IS NULL)
$$;

-- Earlier team apps understand whole-company appointments. Keep branch
-- grants in the scoped relation until an app can check its individual jobs.
CREATE FUNCTION webos_business.sync_team(b uuid,who text) RETURNS void
LANGUAGE plpgsql SET search_path=pg_catalog AS $$
DECLARE team_role text;
BEGIN
    IF webos_business.allowed(b,b,who,'manage') THEN team_role='manager';
    ELSIF webos_business.allowed(b,b,who,'work') THEN team_role='worker'; END IF;
    IF team_role IS NULL THEN DELETE FROM webos_teams.member WHERE business=b AND subject=who;
    ELSE INSERT INTO webos_teams.member(business,subject,role) VALUES(b,who,team_role)
             ON CONFLICT(business,subject) DO UPDATE SET role=excluded.role;
    END IF;
END $$;

CREATE FUNCTION webos_business.make_owner(b uuid,who text,signer text) RETURNS void
LANGUAGE plpgsql SET search_path=pg_catalog AS $$
BEGIN
    INSERT INTO webos_business.ownership(business,owner,since) VALUES(b,who,statement_timestamp())
        ON CONFLICT(business,owner) WHERE until_at IS NULL DO NOTHING;
    INSERT INTO webos_business.appointment(business,scope,person,duty,since,authorized_by)
        SELECT b,b,who,d,statement_timestamp(),signer FROM unnest(ARRAY['manage','work','bookkeep','pay','review']) d
        ON CONFLICT(business,scope,person,duty) WHERE until_at IS NULL DO NOTHING;
    PERFORM webos_business.sync_team(b,who);
END $$;

CREATE FUNCTION webos_business.provision(b uuid,label text,who text,founder text) RETURNS void
LANGUAGE plpgsql SET search_path=pg_catalog AS $$
DECLARE organization text := 'party:'||b::text;
BEGIN
    IF label IS NULL OR length(label) NOT BETWEEN 1 AND 120 OR btrim(label)<>label THEN
        RAISE EXCEPTION 'Enter a business name of 1 to 120 characters.' USING ERRCODE='WB422'; END IF;
    INSERT INTO webos_teams.business(id,name) VALUES(b,label);
    INSERT INTO webos_identity.subject(subject) VALUES(organization);
    INSERT INTO webos_business.workspace(business,provisioner) VALUES(b,who);
    INSERT INTO webos_business.scope(business,id,name) VALUES(b,b,'Whole business');
    INSERT INTO webos_ledger.wallet(id,subject,bucket) VALUES('regular:'||organization,organization,'regular');
    IF founder IS NOT NULL THEN PERFORM webos_business.make_owner(b,founder,who); END IF;
END $$;

CREATE OR REPLACE FUNCTION webos_teams.create_business(team uuid,label text) RETURNS uuid
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE who text:=webos_teams.actor('create');
BEGIN
    PERFORM pg_advisory_xact_lock(4842,hashtext(team::text));
    IF EXISTS (SELECT FROM webos_teams.business WHERE id=team) THEN
        PERFORM webos_teams.manager(team);
        IF NOT EXISTS(SELECT FROM webos_teams.business WHERE id=team AND name=label) THEN
            RAISE EXCEPTION 'Business name differs' USING ERRCODE='WF409'; END IF;
    ELSE PERFORM webos_business.provision(team,label,who,who);
    END IF;
    RETURN team;
END $$;

CREATE FUNCTION webos_business.may_invite(b uuid,who text,k text,s uuid,d text) RETURNS boolean
LANGUAGE sql STABLE SET search_path=pg_catalog AS $$
    SELECT CASE WHEN webos_business.owns(b,who) THEN true
                WHEN k='appointment' THEN webos_business.allowed(b,s,who,'manage') AND webos_business.allowed(b,s,who,d)
                WHEN k='affiliation' THEN webos_business.allowed(b,b,who,'manage')
                ELSE false END
$$;

CREATE FUNCTION webos_business.catalog(person text,sid uuid) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE who text:=webos_business.session_actor(person,sid);
BEGIN
    RETURN jsonb_build_object('eligible',webos_teams.available_to(who),'subject',who,
      'active',(SELECT s.business FROM webos_business.selected s WHERE s.person=who AND webos_business.participates(s.business,who)),
      'companies',coalesce((SELECT jsonb_agg(jsonb_build_object('id',b.id,'name',b.name,'owner',webos_business.owns(b.id,who),
        'canKeepBooks',webos_business.allowed(b.id,b.id,who,'bookkeep')) ORDER BY b.name,b.id)
        FROM webos_teams.business b JOIN webos_business.workspace w ON w.business=b.id WHERE webos_business.participates(b.id,who)),'[]'),
      'existingTeams',coalesce((SELECT jsonb_agg(jsonb_build_object('name',b.name,'role',m.role) ORDER BY b.name,b.id)
        FROM webos_teams.member m JOIN webos_teams.business b ON b.id=m.business
        WHERE m.subject=who AND NOT EXISTS(SELECT FROM webos_business.workspace w WHERE w.business=b.id)),'[]'),
      'invitations',coalesce((SELECT jsonb_agg(jsonb_build_object('id',i.id,'business',b.id,'name',b.name,'kind',i.kind,
        'scope',s.name,'assignment',i.assignment,'inviter',a.username) ORDER BY i.offered_at,i.id)
        FROM webos_business.invitation i JOIN webos_teams.business b ON b.id=i.business
        LEFT JOIN webos_business.scope s ON (s.business,s.id)=(i.business,i.scope)
        LEFT JOIN webos_identity.account a ON a.subject=i.inviter
        WHERE i.recipient=who AND i.answered_at IS NULL AND i.withdrawn_at IS NULL),'[]'));
END $$;

CREATE FUNCTION webos_business.detail(person text,sid uuid,b uuid) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE who text:=webos_business.session_actor(person,sid); w webos_business.workspace%ROWTYPE;
    controlling boolean; full_manager boolean; books boolean;
BEGIN
    IF NOT webos_business.participates(b,who) THEN RAISE EXCEPTION 'Business workspace unavailable.' USING ERRCODE='42501'; END IF;
    SELECT * INTO STRICT w FROM webos_business.workspace WHERE business=b;
    controlling=webos_business.owns(b,who);full_manager=webos_business.allowed(b,b,who,'manage');
    books=webos_business.allowed(b,b,who,'bookkeep');
    RETURN jsonb_build_object('business',b,'name',(SELECT t.name FROM webos_teams.business t WHERE t.id=b),
      'isOwner',controlling,'canManage',full_manager,'canKeepBooks',books,
      'wallet',CASE WHEN books OR webos_business.allowed(b,b,who,'pay') THEN
        (SELECT jsonb_build_object('id',id,'regular',balance::text,'available',(balance-held)::text)
           FROM webos_ledger.wallets WHERE subject=w.subject AND bucket='regular') END,
      'book',CASE WHEN books THEN w.book END,
      'owners',CASE WHEN controlling OR full_manager OR books THEN coalesce((SELECT jsonb_agg(
        jsonb_build_object('person',o.owner,'name',a.username,'from',o.since,'until',o.until_at) ORDER BY o.since,o.owner)
        FROM webos_business.ownership o LEFT JOIN webos_identity.account a ON a.subject=o.owner WHERE o.business=b),'[]') END,
      'scopes',coalesce((SELECT jsonb_agg(jsonb_build_object('id',s.id,'name',s.name) ORDER BY (s.id=b) DESC,s.name,s.id)
        FROM webos_business.scope s WHERE s.business=b AND (controlling OR full_manager OR s.id=b OR EXISTS
          (SELECT FROM webos_business.appointment a WHERE (a.business,a.scope,a.person)=(b,s.id,who) AND a.until_at IS NULL))),'[]'),
      'appointments',coalesce((SELECT jsonb_agg(jsonb_build_object('person',a.person,'name',u.username,'scope',a.scope,
          'scopeName',s.name,'duty',a.duty,'from',a.since,'until',a.until_at,'authorizedBy',a.authorized_by)
        ORDER BY a.since,s.name,a.duty,a.person) FROM webos_business.appointment a JOIN webos_business.scope s
          ON (s.business,s.id)=(a.business,a.scope) LEFT JOIN webos_identity.account u ON u.subject=a.person
        WHERE a.business=b AND (a.person=who OR controlling OR webos_business.allowed(b,a.scope,who,'manage'))),'[]'),
      'affiliations',coalesce((SELECT jsonb_agg(jsonb_build_object('person',a.person,'name',u.username,'relationship',a.relationship,
          'from',a.since,'until',a.until_at) ORDER BY a.since,a.relationship,a.person)
        FROM webos_business.affiliation a LEFT JOIN webos_identity.account u ON u.subject=a.person
        WHERE a.business=b AND (a.person=who OR controlling OR full_manager)),'[]'),
      'statement',CASE WHEN books THEN (SELECT jsonb_build_object('currency',o.currency,'calendar',o.calendar_name,'effective',o.effective,
          'enteredBy',o.entered_by,'enteredName',o.entered_name,'enteredAt',o.entered_at,'charge',(SELECT jsonb_build_object(
            'reference',c.reference,'payer',c.payer,'payerName',CASE WHEN c.payer=o.entered_by THEN o.entered_name ELSE t.name END,
            'actingFor',c.business,'funding',c.bucket,'price','1','unit',c.unit)
            FROM webos_business.service_charge c LEFT JOIN webos_teams.business t ON t.id=c.business AND c.payer='party:'||t.id::text
            WHERE c.reference=o.charge_reference),
          'lines',(SELECT jsonb_agg(jsonb_build_object(
            'account',l.account,'amount',l.amount::text) ORDER BY l.ordinal) FROM webos_business.opening_line l WHERE l.book=o.book))
        FROM webos_business.opening_statement o WHERE o.book=w.book) END);
END $$;

CREATE TABLE webos_business.service_charge (
    reference text PRIMARY KEY REFERENCES webos_ledger.operations(reference),
    business uuid NOT NULL REFERENCES webos_business.workspace,
    actor text NOT NULL REFERENCES webos_identity.subject, payer text NOT NULL REFERENCES webos_identity.subject,
    unit text NOT NULL CHECK(unit='opening-statement'), bucket text NOT NULL CHECK(bucket IN ('regular','trial'))
);
CREATE FUNCTION webos_business.opening_quote(person text,sid uuid,b uuid,paying text) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE who text:=webos_business.session_actor(person,sid); company text; source text;
BEGIN
    IF NOT webos_business.allowed(b,b,who,'bookkeep') THEN
        RAISE EXCEPTION 'Business bookkeeping authority required.' USING ERRCODE='42501'; END IF;
    SELECT w.subject INTO STRICT company FROM webos_business.workspace w WHERE business=b;
    IF paying IS NULL OR (paying<>who AND (paying<>company OR NOT webos_business.allowed(b,b,who,'pay'))) THEN
        RAISE EXCEPTION 'Choose a payer you are authorized to charge.' USING ERRCODE='42501'; END IF;
    SELECT bucket INTO source FROM webos_ledger.wallets WHERE subject=paying AND balance-held>=1
      ORDER BY CASE bucket WHEN 'trial' THEN 0 ELSE 1 END LIMIT 1;
    RETURN jsonb_build_object('unit','opening-statement','price','1','actor',who,'actingFor',b,
        'payer',paying,'funding',source);
END $$;

CREATE FUNCTION webos_business.open_book(who text,sid uuid,b uuid,ref uuid,details jsonb) RETURNS void
LANGUAGE plpgsql SET search_path=pg_catalog AS $$
DECLARE project uuid; c jsonb; item jsonb; entries jsonb:=details->'lines'; idx integer:=0;
    amount numeric; total numeric:=0; fixed text:='business-opening:'||who||':'||ref::text;
BEGIN
    -- An offered personal payment is explicit even when the person can also
    -- pay for the company. A change of wallet requires a new confirmation.
    PERFORM pg_advisory_xact_lock(4833,1);
    c=webos_business.opening_quote(who,sid,b,details->>'payer');
    IF c->>'funding' IS NULL OR c->>'funding' IS DISTINCT FROM details->>'funding'
       OR details->>'price' IS DISTINCT FROM c->>'price' THEN
        RAISE EXCEPTION 'Review the available funds and 1 CC opening statement charge.' USING ERRCODE='WB409'; END IF;
    IF jsonb_typeof(entries) IS DISTINCT FROM 'array' OR jsonb_array_length(entries) NOT BETWEEN 2 AND 100 THEN
        RAISE EXCEPTION 'Enter two to one hundred opening balances.' USING ERRCODE='WB422'; END IF;
    SELECT w.book INTO STRICT project FROM webos_business.workspace w WHERE w.business=b;
    IF EXISTS(SELECT FROM webos_business.opening_statement WHERE book=project) THEN
        RAISE EXCEPTION 'This book already has an opening statement.' USING ERRCODE='WB409'; END IF;
    INSERT INTO webos_business.opening_statement(book,currency,calendar_name,effective,entered_by,entered_name,charge_reference)
       SELECT project,details->>'currency',details->>'calendar',(details->>'effective')::date,who,a.username,fixed
         FROM webos_identity.account a WHERE a.subject=who;
    FOR item IN SELECT value FROM jsonb_array_elements(entries) LOOP
        IF jsonb_typeof(item->'amount') IS DISTINCT FROM 'string' OR item->>'amount' !~ '^-?[0-9]{1,16}([.][0-9]{1,6})?$' THEN
            RAISE EXCEPTION 'Enter opening amounts as signed decimals with up to six places.' USING ERRCODE='WB422'; END IF;
        amount=(item->>'amount')::numeric;total=total+amount;idx=idx+1;
        INSERT INTO webos_business.opening_line VALUES(project,idx,item->>'account',amount);
    END LOOP;
    IF total<>0 THEN RAISE EXCEPTION 'Opening debits and credits must balance.' USING ERRCODE='WB422'; END IF;
    PERFORM webos_ledger.reserve_charge(fixed,c->>'payer',1,'Posted business opening statement');
    PERFORM webos_ledger.finish_charge(fixed,c->>'payer','posted');
    IF NOT EXISTS(SELECT FROM webos_ledger.operations o JOIN webos_ledger.allocations a ON a.operation=o.seq
                  WHERE o.reference=fixed AND o.status='posted' AND a.wallet=(c->>'funding')||':'||(c->>'payer') AND a.amount=1) THEN
        RAISE EXCEPTION 'Review the funding wallet for this action.' USING ERRCODE='WB409'; END IF;
    INSERT INTO webos_business.service_charge VALUES(fixed,b,who,c->>'payer','opening-statement',c->>'funding');
END $$;

CREATE FUNCTION webos_business.select_context(person text,sid uuid,b uuid) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE who text:=webos_business.session_actor(person,sid);
BEGIN
    IF b IS NULL THEN DELETE FROM webos_business.selected s WHERE s.person=who; RETURN; END IF;
    IF NOT webos_business.participates(b,who) THEN
        RAISE EXCEPTION 'Business workspace unavailable.' USING ERRCODE='42501'; END IF;
    INSERT INTO webos_business.selected VALUES(who,b) ON CONFLICT ON CONSTRAINT selected_pkey DO UPDATE SET business=excluded.business;
END $$;

CREATE FUNCTION webos_business.change(person text,sid uuid,b uuid,ref uuid,details jsonb) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE who text:=webos_business.session_actor(person,sid); op text:=details->>'action';
    prior webos_business.command_receipt%ROWTYPE; inv webos_business.invitation%ROWTYPE;
    target text; k text; s uuid; assignment text; approved boolean; provisional boolean;
BEGIN
    IF b IS NULL OR ref IS NULL OR jsonb_typeof(details) IS DISTINCT FROM 'object' THEN
        RAISE EXCEPTION 'A business and action reference are required.' USING ERRCODE='WB422'; END IF;
    PERFORM pg_advisory_xact_lock(4841,hashtext(who||ref::text));
    PERFORM pg_advisory_xact_lock(4842,hashtext(b::text));
    SELECT * INTO prior FROM webos_business.command_receipt WHERE actor=who AND reference=ref;
    IF FOUND THEN
        IF (prior.business,prior.request) IS DISTINCT FROM (b,details) THEN
            RAISE EXCEPTION 'This reference belongs to a different business action.' USING ERRCODE='WB409'; END IF;
        RETURN jsonb_build_object('reference',ref,'business',b,'action',op,'at',prior.accepted_at);
    END IF;
    IF webos_credit.recovery_status(who) IS NOT NULL THEN
        RAISE EXCEPTION 'Renew to make changes in a business workspace.' USING ERRCODE='42501'; END IF;
    IF op='create' THEN
        IF NOT webos_teams.available_to(who) THEN RAISE EXCEPTION 'Business registration is unavailable for this account.' USING ERRCODE='42501'; END IF;
        IF EXISTS(SELECT FROM webos_teams.business WHERE id=b) THEN RAISE EXCEPTION 'This business reference is in use.' USING ERRCODE='WB409'; END IF;
        IF details ? 'client' THEN
            SELECT a.subject INTO target FROM webos_identity.account a WHERE a.username=details->>'client' AND NOT a.disabled;
            IF target IS NULL OR target=who THEN RAISE EXCEPTION 'Choose the client account that will accept ownership.' USING ERRCODE='WB422'; END IF;
            PERFORM webos_business.provision(b,details->>'name',who,NULL);
            INSERT INTO webos_business.invitation(id,business,inviter,recipient,kind) VALUES(ref,b,who,target,'ownership');
        ELSE PERFORM webos_business.provision(b,details->>'name',who,who);
        END IF;
    ELSIF op='branch' THEN
        IF NOT webos_business.allowed(b,b,who,'manage') THEN
            RAISE EXCEPTION 'Whole-business management authority required.' USING ERRCODE='42501'; END IF;
        INSERT INTO webos_business.scope VALUES(b,ref,details->>'name');
    ELSIF op='invite' THEN
        k=details->>'kind';s=(details->>'scope')::uuid;assignment=details->>'assignment';
        IF NOT webos_business.may_invite(b,who,k,s,assignment) THEN
            RAISE EXCEPTION 'You cannot delegate this appointment for that scope.' USING ERRCODE='42501'; END IF;
        SELECT a.subject INTO target FROM webos_identity.account a WHERE a.username=details->>'recipient' AND NOT a.disabled;
        IF target IS NULL OR target=who THEN RAISE EXCEPTION 'Choose another registered person.' USING ERRCODE='WB422'; END IF;
        INSERT INTO webos_business.invitation(id,business,inviter,recipient,kind,scope,assignment)
           VALUES(ref,b,who,target,k,s,assignment);
    ELSIF op='answer' THEN
        SELECT * INTO inv FROM webos_business.invitation WHERE id=(details->>'invitation')::uuid AND business=b AND recipient=who FOR UPDATE;
        IF NOT FOUND OR inv.answered_at IS NOT NULL OR inv.withdrawn_at IS NOT NULL THEN
            RAISE EXCEPTION 'This invitation is unavailable.' USING ERRCODE='WB409'; END IF;
        approved=(details->>'accept')::boolean;
        IF approved THEN
            provisional=inv.kind='ownership' AND EXISTS (SELECT FROM webos_business.workspace w WHERE w.business=b AND w.provisioner=inv.inviter)
              AND NOT EXISTS(SELECT FROM webos_business.ownership WHERE business=b);
            PERFORM FROM webos_identity.account a WHERE a.subject=inv.inviter AND NOT a.disabled FOR SHARE;
            IF NOT FOUND OR webos_credit.recovery_status(inv.inviter) IS NOT NULL OR
                (NOT provisional AND NOT webos_business.may_invite(b,inv.inviter,inv.kind,inv.scope,inv.assignment)) THEN
                RAISE EXCEPTION 'The person offering this role no longer has that authority.' USING ERRCODE='42501'; END IF;
            CASE inv.kind
                WHEN 'affiliation' THEN
                    INSERT INTO webos_business.affiliation(business,person,relationship,since) VALUES(b,who,inv.assignment,statement_timestamp())
                        ON CONFLICT DO NOTHING;
                WHEN 'appointment' THEN
                    INSERT INTO webos_business.appointment(business,scope,person,duty,since,authorized_by)
                      VALUES(b,inv.scope,who,inv.assignment,statement_timestamp(),inv.inviter)
                      ON CONFLICT DO NOTHING;
                    PERFORM webos_business.sync_team(b,who);
                ELSE
                    PERFORM webos_business.make_owner(b,who,inv.inviter);
                    IF inv.kind='successor' THEN
                        UPDATE webos_business.ownership SET until_at=statement_timestamp() WHERE business=b AND owner=inv.inviter AND until_at IS NULL;
                        UPDATE webos_business.appointment a SET until_at=statement_timestamp()
                          WHERE a.business=b AND a.person=inv.inviter AND a.until_at IS NULL;
                        PERFORM webos_business.sync_team(b,inv.inviter);
                    END IF;
            END CASE;
        END IF;
        UPDATE webos_business.invitation SET answered_at=statement_timestamp(),accepted=approved WHERE id=inv.id;
    ELSIF op='leave' THEN
        IF webos_business.owns(b,who) THEN RAISE EXCEPTION 'Have a successor accept your ownership first.' USING ERRCODE='WB409'; END IF;
        IF NOT webos_business.participates(b,who) THEN RAISE EXCEPTION 'Business workspace unavailable.' USING ERRCODE='42501'; END IF;
        UPDATE webos_business.appointment a SET until_at=statement_timestamp() WHERE a.business=b AND a.person=who AND a.until_at IS NULL;
        UPDATE webos_business.affiliation a SET until_at=statement_timestamp() WHERE a.business=b AND a.person=who AND a.until_at IS NULL;
        PERFORM webos_business.sync_team(b,who);
    ELSIF op='end-appointment' THEN
        s=(details->>'scope')::uuid;assignment=details->>'assignment';target=details->>'person';
        IF NOT webos_business.owns(b,who) AND NOT webos_business.may_invite(b,who,'appointment',s,assignment) THEN
            RAISE EXCEPTION 'You cannot end this appointment.' USING ERRCODE='42501'; END IF;
        IF webos_business.owns(b,target) THEN RAISE EXCEPTION 'An owner must hand over their own control.' USING ERRCODE='WB409'; END IF;
        UPDATE webos_business.appointment a SET until_at=statement_timestamp()
          WHERE a.business=b AND a.scope=s AND a.person=target AND a.duty=assignment AND a.until_at IS NULL;
        IF NOT FOUND THEN RAISE EXCEPTION 'This appointment is no longer active.' USING ERRCODE='WB409'; END IF;
        PERFORM webos_business.sync_team(b,target);
    ELSIF op='open-book' THEN PERFORM webos_business.open_book(who,sid,b,ref,details);
    ELSE RAISE EXCEPTION 'Unknown business action.' USING ERRCODE='WB422';
    END IF;
    INSERT INTO webos_business.command_receipt(actor,reference,business,request) VALUES(who,ref,b,details);
    RETURN jsonb_build_object('reference',ref,'business',b,'action',op,'at',statement_timestamp());
END $$;

-- Team, visit and shift managers use the same signed invitation as My businesses.
-- A team created before managed workspaces retains its existing membership rule.
CREATE FUNCTION webos_teams.worker_membership(team uuid,worker text,active boolean) RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE who text; sid uuid; target_name text;
BEGIN
    PERFORM pg_advisory_xact_lock(4842,hashtext(team::text));
    who=webos_teams.manager(team);
    IF active IS NULL OR worker IS NULL THEN RAISE EXCEPTION 'Member and state required' USING ERRCODE='22023'; END IF;
    IF EXISTS(SELECT FROM webos_business.workspace WHERE business=team) THEN
        sid=current_setting('webos_files.session')::uuid;
        IF NOT webos_business.may_invite(team,who,'appointment',team,'work') THEN
            RAISE EXCEPTION 'Company worker delegation required.' USING ERRCODE='42501'; END IF;
        IF webos_business.owns(team,worker) OR webos_business.allowed(team,team,worker,'manage') THEN
            RAISE EXCEPTION 'Expected a worker membership.' USING ERRCODE='22023'; END IF;
        IF active THEN
            IF webos_business.allowed(team,team,worker,'work') THEN RETURN 'active'; END IF;
            IF NOT webos_teams.available_to(worker) THEN RAISE EXCEPTION 'Worker unavailable.' USING ERRCODE='42501'; END IF;
            IF NOT EXISTS(SELECT FROM webos_business.invitation i WHERE i.business=team AND i.scope=team AND i.recipient=worker
                AND i.kind='appointment' AND i.assignment='work' AND i.answered_at IS NULL AND i.withdrawn_at IS NULL
                AND i.inviter=who) THEN
                SELECT a.username INTO STRICT target_name FROM webos_identity.account a WHERE a.subject=worker;
                PERFORM webos_business.change(who,sid,team,gen_random_uuid(),jsonb_build_object('action','invite',
                    'kind','appointment','scope',team,'assignment','work','recipient',target_name));
            END IF;
            RETURN 'invited';
        END IF;
        UPDATE webos_business.invitation i SET withdrawn_at=statement_timestamp(),withdrawn_by=who
            WHERE i.business=team AND i.scope=team AND i.recipient=worker AND i.kind='appointment' AND i.assignment='work'
              AND i.answered_at IS NULL AND i.withdrawn_at IS NULL;
        IF webos_business.allowed(team,team,worker,'work') THEN
            PERFORM webos_business.change(who,sid,team,gen_random_uuid(),jsonb_build_object('action','end-appointment',
                'scope',team,'assignment','work','person',worker));
        END IF;
        RETURN 'removed';
    END IF;
    IF active THEN
        IF NOT webos_teams.available_to(worker) THEN RAISE EXCEPTION 'Worker unavailable' USING ERRCODE='42501'; END IF;
        INSERT INTO webos_teams.member VALUES(team,worker,'worker') ON CONFLICT DO NOTHING;
    ELSE DELETE FROM webos_teams.member WHERE business=team AND subject=worker AND role='worker';
    END IF;
    IF EXISTS(SELECT FROM webos_teams.member WHERE business=team AND subject=worker AND role='manager') THEN
        RAISE EXCEPTION 'Expected a worker membership' USING ERRCODE='22023'; END IF;
    RETURN CASE WHEN active THEN 'active' ELSE 'removed' END;
END $$;
CREATE OR REPLACE FUNCTION webos_teams.set_worker(team uuid,worker text,active boolean) RETURNS void
LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog AS $$
    SELECT webos_teams.worker_membership(team,worker,active)
$$;
REVOKE ALL ON FUNCTION webos_teams.worker_membership(uuid,text,boolean) FROM PUBLIC;
REVOKE ALL ON ALL TABLES IN SCHEMA webos_business FROM PUBLIC;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA webos_business FROM PUBLIC;
COMMIT;
