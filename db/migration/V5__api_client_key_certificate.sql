-- The public key as a self-signed certificate, made with the key pair. The certificate's end date is the key's
-- expiry, so a service given the PEM learns the date with the key. Null for a key made before this.

ALTER TABLE udaped.api_client_key ADD COLUMN certificate_pem text NULL;
