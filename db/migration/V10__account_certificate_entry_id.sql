-- Adding to a set what its recipe gained since. The certificate service gives every entry of a recipe an id that
-- stays the same through any edit of the entry, its label included. Kept with the certificate, it says which
-- entries of the recipe a set already has, so the ones it lacks can be made without making the rest again. Null
-- for a certificate asked for on its own, and for one made before the certificate service gave ids: that one is
-- matched to its entry by label once and keeps the id from then on.

ALTER TABLE udaped.account_certificate
    ADD COLUMN entry_id text NULL;

-- The names a set was asked for with. A later run for the entries the set lacks sends the same names, and each
-- new certificate gets its own from them as in the first run. Null for a set made before this: its names are
-- then read from a certificate of the set that is meant to work.

ALTER TABLE udaped.account_certificate_set
    ADD COLUMN subject_alt_names jsonb NULL;
