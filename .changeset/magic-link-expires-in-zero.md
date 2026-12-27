---
"better-auth": patch
---

Magic links now expire immediately when `expiresIn` is `0` instead of falling back to the five-minute default.
