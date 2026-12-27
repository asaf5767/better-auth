---
"better-auth": patch
---

Username validation now honors `minUsernameLength: 0` and `maxUsernameLength: 0` instead of replacing zero with the default limits.
