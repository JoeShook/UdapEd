-- The client certificates a signed-in person asked UdapEd for. UdapEd makes the key pair, orders the
-- certificate from the certificate service (Sigyll) with a signing request, and keeps the certificate here.
-- The private key is in the key vault (Secret Manager in production) and vault_reference says where; it
-- never comes back out through UdapEd's pages. A person is known by who signed them in (issuer) and the
-- subject that sign-in named, as in user_profile.

CREATE TABLE udaped.account_certificate
(
    id               uuid        NOT NULL,
    issuer           text        NOT NULL,
    subject          text        NOT NULL,
    -- What the person called it.
    label            text        NOT NULL,
    trust_domain     text        NOT NULL,
    profile          text        NOT NULL,
    -- The one URI the certificate names. UdapEd chose it; the person did not type it.
    subject_alt_name text        NOT NULL,
    -- Hex, upper case, as the certificate service gives it. It is what a certificate is revoked by.
    serial_number    text        NOT NULL,
    thumbprint       text        NOT NULL,
    key_algorithm    text        NOT NULL,
    not_before       timestamptz NOT NULL,
    not_after        timestamptz NOT NULL,
    certificate_pem  text        NOT NULL,
    -- The certificates that issued it, the issuer first, as the certificate service returned them.
    chain_pem        text        NOT NULL,
    vault_reference  text        NOT NULL,
    -- issued: in use. revoked: the person revoked it. Expired is not a state: not_after says so.
    state            text        NOT NULL DEFAULT 'issued',
    created_at       timestamptz NOT NULL DEFAULT now(),
    revoked_at       timestamptz NULL,
    CONSTRAINT account_certificate_pk PRIMARY KEY (id),
    CONSTRAINT account_certificate_serial_number UNIQUE (serial_number),
    CONSTRAINT account_certificate_state CHECK (state IN ('issued', 'revoked'))
);

-- A person's certificates, newest first.
CREATE INDEX account_certificate_owner ON udaped.account_certificate (issuer, subject, created_at DESC);
