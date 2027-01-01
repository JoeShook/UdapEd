-- What people do in UdapEd, for its administrators: one row each time a person's step reaches another server
-- (discovery, registration, a token, FHIR data) or changes one of their certificates, and whether it worked.
-- Nothing secret and nothing clinical goes in here: no tokens, keys, request or response bodies, search terms
-- or addresses of the person's device. The server removes rows older than its retention period.

CREATE TABLE udaped.activity_event
(
    id          bigint GENERATED ALWAYS AS IDENTITY,
    occurred_at timestamptz NOT NULL DEFAULT now(),
    -- Who, as user_profile names a person. Both empty for a visitor who is not signed in.
    issuer      text,
    subject     text,
    -- The address the person signed in with, as it was then, so the list can be read.
    email       text,
    -- For a visitor: a one-way mark of the browser session, so visitors can be counted and not told apart from people.
    visitor     text,
    -- The step: discovery, certificate, registration, token, data, sign-in, identity-provider.
    kind        text        NOT NULL,
    succeeded   boolean     NOT NULL,
    -- The host name of the server the step went to, when it went to one.
    target      text,
    -- A few words more: the grant type, the community, what was done with the certificate.
    detail      text,
    CONSTRAINT activity_event_pk PRIMARY KEY (id),
    CONSTRAINT activity_event_person CHECK ((issuer IS NULL) = (subject IS NULL))
);

CREATE INDEX activity_event_occurred_at ON udaped.activity_event (occurred_at);
CREATE INDEX activity_event_person ON udaped.activity_event (issuer, subject, occurred_at) WHERE issuer IS NOT NULL;
