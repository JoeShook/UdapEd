-- Renewing one certificate. The certificate service says what each certificate of a recipe was made from: a
-- fingerprint of the recipe's entry and of what its profile puts in a certificate. Kept with the certificate, it
-- shows later that the recipe has changed since, so the person can renew that one certificate. Null for a
-- certificate asked for on its own, and for one made before the certificate service said.

ALTER TABLE udaped.account_certificate
    ADD COLUMN entry_fingerprint text NULL;
