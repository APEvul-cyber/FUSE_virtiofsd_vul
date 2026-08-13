# virtiofsd: uid==0 skips permission check and setreuid

**Affected:** `do_access()` and `UnixCredentials`.
**CWE:** CWE-250

`uid==0` in `fuse_in_header` is treated as host root. User-namespace / remapped guest root is still uid 0 on the wire. Access checks are skipped; operations run as the daemon.

## Reproduce

See `poc_test.sh` / daemon helpers in this dir.

**Fix:** apply mapped host UID, or never treat FUSE uid 0 as trusted root under userns.