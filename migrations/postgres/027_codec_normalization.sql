BEGIN;

-- An app may accept a legacy portable shape with duplicate representations
-- of its business data. Its pinned codec names the function that validates
-- that shape and prepares a single canonical document. Existing codecs keep
-- the submitted object as their canonical input.
ALTER TABLE webos_files.project_codec ADD COLUMN normalizer name;

CREATE OR REPLACE FUNCTION webos_files.write_generated(
    spec webos_files.project_codec,who text,item_id uuid,edition bigint,doc jsonb)
RETURNS bytea LANGUAGE plpgsql SET search_path=pg_catalog AS $$
DECLARE rendered jsonb; body bytea;
BEGIN
    IF spec.normalizer IS NOT NULL THEN
        EXECUTE format('SELECT %I.%I($1)',spec.function_schema,spec.normalizer) INTO doc USING doc;
        IF jsonb_typeof(doc) IS DISTINCT FROM 'object' THEN
            RAISE EXCEPTION 'Project normalizer must return an object' USING ERRCODE='22023';
        END IF;
    END IF;
    EXECUTE format('SELECT %I.%I($1,$2,$3,$4)',spec.function_schema,spec.writer) USING who,item_id,edition,doc;
    EXECUTE format('SELECT %I.%I($1,$2,$3)',spec.function_schema,spec.reader) INTO rendered USING who,item_id,edition;
    IF rendered IS DISTINCT FROM doc THEN
        RAISE EXCEPTION 'Project records do not reconstruct the submitted document' USING ERRCODE='22023';
    END IF;
    body:=convert_to(rendered::text,'UTF8');
    IF octet_length(body)>134217728 THEN
        RAISE EXCEPTION 'Generated project exceeds file size limit' USING ERRCODE='22023';
    END IF;
    RETURN body;
END;
$$;

COMMIT;
