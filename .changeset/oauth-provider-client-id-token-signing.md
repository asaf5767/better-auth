---
"@better-auth/oauth-provider": minor
"@better-auth/core": minor
"better-auth": minor
---

OpenID Connect clients can select an ID token signing algorithm with `id_token_signed_response_alg`. The provider advertises supported algorithms in discovery and uses the client's selection for ID tokens and back-channel logout tokens. Configure additional algorithms in `jwks.keyPairConfigs` and provision their keys before clients select them. If a key for an additional algorithm is withdrawn, a failed code exchange can be retried after a key is restored. Clients that omit the field continue to use the primary signing key.

For adapters that require a database schema, apply the OAuth provider migration first. It adds the integer `metadataRevision` field to `oauthClient` with a default of `0`. Then upgrade every instance that issues tokens or writes client records. Set `id_token_signed_response_alg`, including in Client ID Metadata Documents (CIMD), only after all those instances are upgraded. Older instances can sign with the primary algorithm and erase the selection when replacing client metadata.

Increment `metadataRevision` in the same write whenever you edit an OAuth client row directly in the database. Concurrent-write protection takes full effect after all client writers are upgraded.
