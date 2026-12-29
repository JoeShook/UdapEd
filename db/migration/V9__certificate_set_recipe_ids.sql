-- The certificate service names a trust domain and a recipe by ids that never change; their names can. A set is
-- matched to its recipe by these ids. The names stay, as what the set was made from was called at the time. Null
-- for a set made before the certificate service gave ids, until UdapEd finds its recipe by those names.

ALTER TABLE udaped.account_certificate_set
    ADD COLUMN trust_domain_id text NULL,
    ADD COLUMN recipe_id text NULL;
