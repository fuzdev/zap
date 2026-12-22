---
'@fuzdev/zap': patch
---

fix: a created user's existing home gets the user's group on Ubuntu 25.10 and later

- the step named the group as `<name>:`, which uutils' `chown` reads as no group change, so a home that was there before the account kept its old group; it now looks the group up with `id -g` and names it
