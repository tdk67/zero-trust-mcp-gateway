-- T-02b-1: Isolated PostgreSQL 16 databases, NOLOGIN owner roles, and least-privilege runtime group roles.
-- Executed by the official Postgres entrypoint as superuser `postgres` (zero passwords in SQL).

-- 1. Isolated databases
CREATE DATABASE keycloak;
CREATE DATABASE tickets;
CREATE DATABASE gateway;
CREATE DATABASE audit;
CREATE DATABASE scheduler;

REVOKE CONNECT ON DATABASE postgres FROM PUBLIC;
REVOKE ALL ON DATABASE keycloak FROM PUBLIC;
REVOKE ALL ON DATABASE tickets FROM PUBLIC;
REVOKE ALL ON DATABASE gateway FROM PUBLIC;
REVOKE ALL ON DATABASE audit FROM PUBLIC;
REVOKE ALL ON DATABASE scheduler FROM PUBLIC;

-- 2. NOLOGIN Alembic/schema owner roles (Alembic migrations connect as postgres and execute SET ROLE <db>_owner before DDL)
CREATE ROLE tickets_owner NOLOGIN;
CREATE ROLE gateway_owner NOLOGIN;
CREATE ROLE audit_owner NOLOGIN;
CREATE ROLE scheduler_owner NOLOGIN;

-- 3. NOLOGIN least-privilege runtime group roles (inherited by OpenBao dynamic roles)
CREATE ROLE tickets_app NOLOGIN;
CREATE ROLE gateway_app NOLOGIN;
CREATE ROLE audit_writer NOLOGIN;
CREATE ROLE audit_reader NOLOGIN;
CREATE ROLE scheduler_app NOLOGIN;

-- Per-database CONNECT privileges (zero cross-DB access)
GRANT CONNECT ON DATABASE tickets TO tickets_owner, tickets_app;
GRANT CONNECT ON DATABASE gateway TO gateway_owner, gateway_app;
GRANT CONNECT ON DATABASE audit TO audit_owner, audit_writer, audit_reader;
GRANT CONNECT ON DATABASE scheduler TO scheduler_owner, scheduler_app;

-- 4. Tickets DB privileges
\connect tickets
REVOKE ALL ON SCHEMA public FROM PUBLIC;
ALTER SCHEMA public OWNER TO tickets_owner;
GRANT USAGE ON SCHEMA public TO tickets_app;

ALTER DEFAULT PRIVILEGES FOR ROLE tickets_owner IN SCHEMA public
    GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO tickets_app;
ALTER DEFAULT PRIVILEGES FOR ROLE tickets_owner IN SCHEMA public
    GRANT USAGE, SELECT ON SEQUENCES TO tickets_app;

-- 5. Gateway DB privileges
\connect gateway
REVOKE ALL ON SCHEMA public FROM PUBLIC;
ALTER SCHEMA public OWNER TO gateway_owner;
GRANT USAGE ON SCHEMA public TO gateway_app;

ALTER DEFAULT PRIVILEGES FOR ROLE gateway_owner IN SCHEMA public
    GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO gateway_app;
ALTER DEFAULT PRIVILEGES FOR ROLE gateway_owner IN SCHEMA public
    GRANT USAGE, SELECT ON SEQUENCES TO gateway_app;

-- 6. Audit DB privileges (append-only writer: INSERT only; reader: SELECT only)
\connect audit
REVOKE ALL ON SCHEMA public FROM PUBLIC;
ALTER SCHEMA public OWNER TO audit_owner;
GRANT USAGE ON SCHEMA public TO audit_writer, audit_reader;

ALTER DEFAULT PRIVILEGES FOR ROLE audit_owner IN SCHEMA public
    GRANT INSERT ON TABLES TO audit_writer;
ALTER DEFAULT PRIVILEGES FOR ROLE audit_owner IN SCHEMA public
    GRANT USAGE ON SEQUENCES TO audit_writer;
ALTER DEFAULT PRIVILEGES FOR ROLE audit_owner IN SCHEMA public
    GRANT SELECT ON TABLES TO audit_reader;

-- 7. Scheduler DB privileges (schemas: scheduler, dbos; runtime cannot CREATE)
\connect scheduler
REVOKE ALL ON SCHEMA public FROM PUBLIC;
ALTER SCHEMA public OWNER TO scheduler_owner;
CREATE SCHEMA scheduler AUTHORIZATION scheduler_owner;
CREATE SCHEMA dbos AUTHORIZATION scheduler_owner;
GRANT USAGE ON SCHEMA scheduler, dbos TO scheduler_app;

ALTER DEFAULT PRIVILEGES FOR ROLE scheduler_owner IN SCHEMA scheduler
    GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO scheduler_app;
ALTER DEFAULT PRIVILEGES FOR ROLE scheduler_owner IN SCHEMA scheduler
    GRANT USAGE, SELECT ON SEQUENCES TO scheduler_app;
ALTER DEFAULT PRIVILEGES FOR ROLE scheduler_owner IN SCHEMA dbos
    GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO scheduler_app;
ALTER DEFAULT PRIVILEGES FOR ROLE scheduler_owner IN SCHEMA dbos
    GRANT USAGE, SELECT ON SEQUENCES TO scheduler_app;
