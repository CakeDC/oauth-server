-- cakedc/oauth-server 1.1.0: the token family index also covers `revoked_at`, so that revoking several families at
-- once does not deadlock on MySQL and MariaDB. Run it once, after a backup, with your table prefix if it is not
-- `oauth_`. See docs/storage.md.
ALTER TABLE oauth_tokens
    DROP INDEX oauth_tokens_family_id,
    ADD INDEX oauth_tokens_family_id_revoked_at (family_id, revoked_at);
