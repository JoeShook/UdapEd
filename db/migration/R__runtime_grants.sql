-- What the server's own database login may do: read and write rows, and nothing else. It cannot create,
-- change or drop tables; only the login that runs these scripts can.
--
-- The login exists in production (Cloud SQL, signed in with its service account, no password). On a
-- developer's machine the server signs in as the owner and there is no such login, so this script does
-- nothing there.
--
-- Flyway runs this script again whenever its text changes. Tables added by later scripts are covered by
-- the default privileges set here, which apply to whatever the login running Flyway creates.

DO $$
DECLARE
    runtime_login constant text := '${runtimeLogin}';
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = runtime_login) THEN
        RAISE NOTICE 'Login % does not exist here; no grants made.', runtime_login;
        RETURN;
    END IF;

    EXECUTE format('GRANT USAGE ON SCHEMA udaped TO %I', runtime_login);
    EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA udaped TO %I', runtime_login);
    EXECUTE format('GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA udaped TO %I', runtime_login);
    EXECUTE format('ALTER DEFAULT PRIVILEGES IN SCHEMA udaped GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO %I', runtime_login);
    EXECUTE format('ALTER DEFAULT PRIVILEGES IN SCHEMA udaped GRANT USAGE, SELECT ON SEQUENCES TO %I', runtime_login);
END
$$;
