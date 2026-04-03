# virtiofsd: do_create() passes guest-supplied S_ISUID/S_ISGID to host filesystem, enabling guest-to-host privilege escalation

## Summary

`do_create()` in virtiofsd passes the `mode` parameter from `FUSE_CREATE` directly to `open_relative_to()` → `openat2()`/`openat()` without stripping `S_ISUID` or `S_ISGID` bits. Since virtiofsd runs as root on the host, a guest VM user can create setuid-root files on the host-side shared directory, potentially escalating to host root privileges.

## Details

In `src/passthrough/mod.rs`, `do_create()` (around line 1160) calls:

```rust
self.open_relative_to(
    parent_file,
    name,
    flags as i32 | libc::O_CREAT | libc::O_EXCL,
    mode.into(),
)?
```

The `mode` value comes directly from the guest's `FUSE_CREATE` request with no sanitization. When a guest user calls `open(path, O_CREAT|O_WRONLY, 04711)`, the mode `04711` — including `S_ISUID` — is passed through to `openat2()`/`openat()` on the host filesystem.

virtiofsd runs as root on the host, so the file is created as `root:root` with mode `04711` on the host-side shared directory. The daemon reports `attr.uid=0` and `attr.mode` with `S_ISUID` back to the guest kernel.

If the mount inside the guest does not have `nosuid`, executing this file runs with `euid=0`.

virtiofsd has previously addressed related setuid/setgid issues:
- **CVE-2022-0358**: Supplementary group IDs not set correctly, allowing setgid bypass
- **CVE-2021-20263**: `security.capabilities` xattr not cleared on write, preserving setuid-equivalent capabilities

The `FUSE_CREATE` mode path was not covered by these fixes and remains unprotected.

## PoC

Prerequisites:
- QEMU/KVM VM with virtiofsd sharing a host directory
- virtiofsd running as root on the host

```bash
# Host: Start virtiofsd
virtiofsd --socket-path=/tmp/vfsd.sock --shared-dir=/srv/shared

# Guest: Create setuid file through the shared mount
python3 -c "
import os
fd = os.open('/mnt/shared/exploit', os.O_CREAT | os.O_WRONLY | os.O_EXCL, 0o4711)
os.write(fd, open('/usr/bin/id', 'rb').read())
os.close(fd)
"

# Host: Verify
stat /srv/shared/exploit
# mode=4711, uid=0, gid=0, S_ISUID set
```

## Impact

virtiofsd is the reference virtio-fs daemon for QEMU/KVM virtual machine file sharing. It runs as root on the host to provide shared filesystem access to guest VMs.

This vulnerability allows a **guest-to-host privilege escalation**: an unprivileged user inside a guest VM can create setuid-root files on the host filesystem through the shared directory. If the shared directory is accessible from the host (or from other guests), executing the file grants root privileges.

Affected scenarios:
- QEMU/KVM deployments using virtiofsd for shared directories
- Multi-tenant VM environments where guests share host directories
- Any configuration where virtiofsd runs as root and the shared directory mount lacks `nosuid`

This is a cross-trust-boundary escalation: the guest is less trusted than the host, yet guest-supplied mode bits are applied to host-side root-owned files without sanitization.

## Suggested Fix

Strip `S_ISUID` and `S_ISGID` from the mode before passing it to `open_relative_to()`:

```rust
fn do_create(
    &self,
    /* ... */
) -> io::Result<(Entry, Option<Handle>, OpenOptions)> {
    // Strip setuid/setgid bits — guest users must not create
    // setuid-root files on the host filesystem.
    let safe_mode = mode & !(libc::S_ISUID | libc::S_ISGID) as u32;

    // ... existing code ...
    self.open_relative_to(
        parent_file,
        name,
        flags as i32 | libc::O_CREAT | libc::O_EXCL,
        safe_mode.into(),
    )?
```

A more granular approach would check the caller's UID from the FUSE request context and only strip the bits for non-root callers.

---

**Full PoC and scripts**: [GitHub Repository](https://github.com/APEvul-cyber/FUSE_virtiofsd_vul/tree/main/CREATE_mode_response)
