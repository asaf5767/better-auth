---
"@better-auth/memory-adapter": patch
---

Memory adapter `starts_with` and `ends_with` filters now skip rows whose field is null instead of throwing. Queries that include a nullable string field no longer fail the whole read.
