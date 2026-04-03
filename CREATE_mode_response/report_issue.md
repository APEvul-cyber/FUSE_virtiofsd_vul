# do_create() does not strip S_ISUID/S_ISGID from guest-supplied mode

`do_create()` in `src/passthrough/mod.rs` passes the `mode` parameter from `FUSE_CREATE` directly to `open_relative_to()` without stripping `S_ISUID` or `S_ISGID`. Since virtiofsd runs as root on the host, a guest user can create setuid-root files on the host-side shared directory.

This is the same class of issue as CVE-2022-0358 (supplementary group handling) and CVE-2021-20263 (security.capabilities xattr not cleared), but in the `FUSE_CREATE` mode path which was not covered by those fixes.

## Steps to Reproduce

1. Start virtiofsd as root on the host:
   ```bash
   virtiofsd --socket-path=/tmp/vfsd.sock --shared-dir=/srv/shared
   ```
2. Inside a guest VM with the shared directory mounted:
   ```bash
   python3 -c "
   import os
   fd = os.open('/mnt/shared/test', os.O_CREAT | os.O_WRONLY | os.O_EXCL, 0o4711)
   os.close(fd)
   "
   ```
3. On the host, inspect the shared directory:
   ```bash
   stat /srv/shared/test
   ```

## Expected Behavior

`S_ISUID` and `S_ISGID` should be stripped from the mode when the requesting context is a guest user (not host root). Guest-supplied mode bits should not create setuid-root files on the host filesystem.

## Actual Behavior

The host-side file is created with `mode=04711`, `uid=0`, `gid=0`. The `S_ISUID` bit is preserved on a root-owned file on the host. This is a guest-to-host privilege escalation vector.

## Affected Code

`src/passthrough/mod.rs`, `do_create()` (around line 1160):

```rust
self.open_relative_to(
    parent_file,
    name,
    flags as i32 | libc::O_CREAT | libc::O_EXCL,
    mode.into(),
)?
```

`mode` is used directly from the FUSE request with no sanitization of `S_ISUID`/`S_ISGID` bits.

## Suggested Fix

Strip setuid/setgid bits before the `open_relative_to()` call:

```rust
let safe_mode = mode & !(libc::S_ISUID | libc::S_ISGID) as u32;
self.open_relative_to(
    parent_file,
    name,
    flags as i32 | libc::O_CREAT | libc::O_EXCL,
    safe_mode.into(),
)?
```

---

**Full PoC and scripts**: [GitHub Repository](https://github.com/APEvul-cyber/FUSE_virtiofsd_vul/tree/main/CREATE_mode_response)
