-- A certificate a person uploaded and asked UdapEd to keep, beside the ones UdapEd ordered for them. Its key is
-- in the key vault like any other. Nothing here issued it, so it has no trust domain or profile unless its
-- issuer is one the person already has certificates from, and it can be neither renewed nor revoked here.

ALTER TABLE udaped.account_certificate
    ADD COLUMN source text NOT NULL DEFAULT 'issued',
    ADD CONSTRAINT account_certificate_source CHECK (source IN ('issued', 'uploaded'));

-- A serial number is one authority's to give out once. That holds for what the certificate service issued;
-- two people may upload the same file, and two authorities may use the same number.
ALTER TABLE udaped.account_certificate
    DROP CONSTRAINT account_certificate_serial_number;

CREATE UNIQUE INDEX account_certificate_serial_number
    ON udaped.account_certificate (serial_number) WHERE source = 'issued';

-- A person keeps an uploaded certificate once: uploading it again finds the one they have.
CREATE UNIQUE INDEX account_certificate_uploaded
    ON udaped.account_certificate (issuer, subject, thumbprint) WHERE source = 'uploaded';
