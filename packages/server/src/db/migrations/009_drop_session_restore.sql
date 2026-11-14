-- Sessions resume from the key and session id kept in the browser, so the
-- restore cookie and its rotating secrets are gone.
alter table sessions drop column if exists restore_token_hash;
alter table sessions drop column if exists restore_family_hash;
