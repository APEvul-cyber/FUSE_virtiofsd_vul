# virtiofsd: guest FUSE_CREATE can create host setuid-root files

**Affected:** virtiofsd `do_create()` → `open_relative_to()`.
**CWE:** CWE-269

Guest `open(..., 04711)` is passed to host `openat` with no S_ISUID strip. Daemon is host root. Related history: CVE-2022-0358, CVE-2021-20263 (other setuid/cap paths).

## Reproduce

Shared dir + guest `open(..., 04711)`. See `poc_create_mode_setuid.sh`.

**Fix:** drop S_ISUID/S_ISGID unless explicitly allowed.