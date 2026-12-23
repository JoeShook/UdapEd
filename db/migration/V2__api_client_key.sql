-- The key pairs UdapEd signs with when it calls another service's API as a client, for example the
-- certificate service. Only the public half is here. The private half is in the key vault (Secret Manager
-- in production) and vault_reference says where; it never comes back out through UdapEd's pages.

CREATE TABLE udaped.api_client_key
(
    key_id          text        NOT NULL,
    -- Which API the key is for, for example 'sigyll'.
    purpose         text        NOT NULL,
    algorithm       text        NOT NULL,
    public_jwk      jsonb       NOT NULL,
    vault_reference text        NOT NULL,
    -- new: made, not yet registered at the other service. current: the one in use. retired: replaced.
    state           text        NOT NULL DEFAULT 'new',
    created_at      timestamptz NOT NULL DEFAULT now(),
    created_by      text        NOT NULL,
    confirmed_at    timestamptz NULL,
    retired_at      timestamptz NULL,
    CONSTRAINT api_client_key_pk PRIMARY KEY (key_id),
    CONSTRAINT api_client_key_state CHECK (state IN ('new', 'current', 'retired'))
);

-- At most one key in use, and at most one waiting, for each API.
CREATE UNIQUE INDEX api_client_key_one_current ON udaped.api_client_key (purpose) WHERE state = 'current';
CREATE UNIQUE INDEX api_client_key_one_new ON udaped.api_client_key (purpose) WHERE state = 'new';
