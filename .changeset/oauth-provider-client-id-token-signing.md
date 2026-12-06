---
"@better-auth/oauth-provider": minor
"@better-auth/core": minor
"better-auth": minor
---

OpenID Connect clients can select an ID token signing algorithm with `id_token_signed_response_alg`. The provider advertises supported algorithms in discovery and uses the client's selection for ID tokens and back-channel logout tokens. Configure additional algorithms in `jwks.keyPairConfigs` and provision their keys before clients select them. If a key for an additional algorithm is withdrawn, a failed code exchange can be retried after a key is restored. Clients that omit the field continue to use the primary signing key.

If you build discovery metadata directly, await `resolveOidcServerMetadata(ctx, options)` to use the discovery endpoint's refresh policy. The synchronous `oidcServerMetadata(ctx, options)` returns the last checked signing capabilities and lists the configured primary algorithm before the first check.

Every `oauthProvider()` setup with a database needs the integer `metadataRevision` field on `oauthClient`, with a default of `0`. For the built-in Kysely adapter, run `npx auth@latest migrate` before deploying. For an ORM, run `npx auth@latest generate` and apply the schema with your ORM. Then upgrade every instance that issues tokens or writes client records. Set `id_token_signed_response_alg`, including in Client ID Metadata Documents (CIMD), only after all those instances are upgraded. Older instances can sign with the primary algorithm and erase the selection when replacing client metadata.

Increment `metadataRevision` in the same write whenever you edit an OAuth client row directly in the database. Concurrent-write protection takes full effect after all client writers are upgraded.
