-- UdapEd's own tables. Flyway applies these scripts; the server never creates or changes tables.

CREATE SCHEMA udaped;

-- One row per signed-in person: what the browser used to keep on its own (servers, registrations, preferences).
-- Nothing secret goes in here: no private keys, passwords or tokens.
CREATE TABLE udaped.user_profile
(
    issuer     text        NOT NULL,
    subject    text        NOT NULL,
    profile    jsonb       NOT NULL,
    -- Goes up by one on every save. A save names the revision it started from, so two browsers cannot
    -- silently overwrite each other.
    revision   bigint      NOT NULL DEFAULT 1,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT user_profile_pk PRIMARY KEY (issuer, subject),
    CONSTRAINT user_profile_is_object CHECK (jsonb_typeof(profile) = 'object')
);

-- The keys ASP.NET uses to protect its cookies, kept here so a sign-in survives a restart or a new revision.
CREATE TABLE udaped.data_protection_key
(
    friendly_name text        NOT NULL,
    xml           text        NOT NULL,
    created_at    timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT data_protection_key_pk PRIMARY KEY (friendly_name)
);
