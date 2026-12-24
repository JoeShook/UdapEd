-- When the administrator who made a key meant it to stop being used. A key pair has no end date of its own;
-- this is the date UdapEd reminds its administrators by. Null: no date was chosen.

ALTER TABLE udaped.api_client_key ADD COLUMN expires_at timestamptz NULL;
