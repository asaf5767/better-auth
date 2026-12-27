---
"better-auth": patch
---

Two-factor email OTP now honors `allowedAttempts: 0` and `period: 0` instead of replacing zero with the default attempt limit or lifetime.
