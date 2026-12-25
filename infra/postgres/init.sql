-- Append-only protection for audit_logs and review_history in PostgreSQL.
-- Applied on database initialization.

CREATE OR REPLACE FUNCTION prevent_append_only_mutation()
RETURNS TRIGGER AS $$
BEGIN
    RAISE EXCEPTION 'Table % is append-only; % operations are prohibited.', TG_TABLE_NAME, TG_OP;
END;
$$ LANGUAGE plpgsql;

-- Triggers are attached after Alembic creates tables via migration SQL (see 0001_initial_schema.py).
