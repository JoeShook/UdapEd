-- A set of certificates a signed-in person asked for in one go: the certificate service (Sigyll) makes the
-- keys and the certificates from a recipe, some of them wrong on purpose (expired, revoked, wrongly named), so
-- that the person can try every way a server accepts or refuses a client. Each certificate of a set is a row
-- of account_certificate like one asked for on its own, with its key in the key vault, and is used, downloaded,
-- revoked and deleted the same way.

CREATE TABLE udaped.account_certificate_set
(
    id           uuid        NOT NULL,
    issuer       text        NOT NULL,
    subject      text        NOT NULL,
    -- What the person called it.
    name         text        NOT NULL,
    trust_domain text        NOT NULL,
    -- The recipe's name at the certificate service.
    recipe       text        NOT NULL,
    -- The certificate service's own id for the run that made the set.
    run_id       text        NOT NULL,
    -- False when the certificate service said the set is not all it should be: a certificate failed, or one
    -- that should have come back revoked did not.
    complete     boolean     NOT NULL,
    -- The certificates the recipe names that were not made, with the certificate service's reason:
    -- [{"label","description","error"}]. They have no certificate, so they are not rows of account_certificate.
    failed       jsonb       NOT NULL DEFAULT '[]',
    created_at   timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT account_certificate_set_pk PRIMARY KEY (id)
);

-- A person's sets, newest first.
CREATE INDEX account_certificate_set_owner ON udaped.account_certificate_set (issuer, subject, created_at DESC);

ALTER TABLE udaped.account_certificate
    -- The set the certificate is part of; null for one asked for on its own.
    ADD COLUMN set_id            uuid    NULL,
    -- The certificate's label in the recipe ("valid", "expired").
    ADD COLUMN entry_label       text    NULL,
    -- False for a certificate made wrong on purpose. fault_code says how (the certificate service's code, which
    -- does not change) and fault_description is its sentence for people.
    ADD COLUMN expected_to_work  boolean NOT NULL DEFAULT true,
    ADD COLUMN fault_code        text    NULL,
    ADD COLUMN fault_description text    NULL,
    -- What the certificate service said went wrong with a certificate it still handed over.
    ADD COLUMN warning           text    NULL,
    -- Every name the certificate carries: [{"type":"uri","value":"..."}]. subject_alt_name stays, and holds the
    -- first of them.
    ADD COLUMN subject_alt_names jsonb   NOT NULL DEFAULT '[]',
    -- A set's certificates are deleted before the set is, one statement after the other: nothing cascades, so
    -- no row that points at a key disappears without that key having been dealt with.
    ADD CONSTRAINT account_certificate_set_fk FOREIGN KEY (set_id) REFERENCES udaped.account_certificate_set (id);

UPDATE udaped.account_certificate
SET subject_alt_names = jsonb_build_array(jsonb_build_object('type', 'uri', 'value', subject_alt_name));

CREATE INDEX account_certificate_set_members ON udaped.account_certificate (set_id) WHERE set_id IS NOT NULL;
