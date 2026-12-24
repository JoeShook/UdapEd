-- Which certificate service (Sigyll) this UdapEd calls, and the client id that service's portal gave it.
-- An administrator sets both on the page "Sigyll API client key". There is at most one row. Without a row
-- the server's own settings (SigyllApi:BaseAddress, SigyllApi:ClientId) are used, when it has them.

CREATE TABLE udaped.sigyll_connection
(
    only_row     boolean     NOT NULL DEFAULT true,
    base_address text        NOT NULL,
    -- Empty until UdapEd's key is registered at that Sigyll and its portal has given the client id.
    client_id    text        NOT NULL DEFAULT '',
    updated_at   timestamptz NOT NULL DEFAULT now(),
    updated_by   text        NOT NULL,
    CONSTRAINT sigyll_connection_pk PRIMARY KEY (only_row),
    CONSTRAINT sigyll_connection_one_row CHECK (only_row)
);
