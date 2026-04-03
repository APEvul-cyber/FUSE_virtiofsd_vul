# virtiofsd Unconditional Root UID Bypass in Permission Checks and Credential Switching Allows Guest Privilege Escalation

## Summary

virtiofsd unconditionally skips permission checks and credential switching when the requesting user's UID is 0 in two separate code paths: `do_access()` in `src/passthrough/mod.rs` bypasses access control, and `UnixCredentials` in `src/passthrough/credentials.rs` skips `setreuid()`/`setregid()` calls. In QEMU/KVM deployments where user namespace remapping is used, a guest process running as `uid=0` inside a remapped namespace triggers the bypass even though it corresponds to an unprivileged host user, granting unrestricted access to all files on the shared directory.

## Details

**Path 1 — `do_access()` in `src/passthrough/mod.rs`:**

```rust
if !ctx.uid.is_root() {
    // ... perform permission check ...
}
// uid==0: permission check is entirely skipped
```

When `fuse_in_header.uid == 0`, the function returns success without evaluating any file permissions.

**Path 2 — Credential switching in `src/passthrough/credentials.rs`:**

```rust
let change_uid = !self.uid.is_root() && self.uid != current_uid;
```

When `uid==0`, `change_uid` is `false`, so `setreuid()` is never called. The virtiofsd process continues to operate with its own credentials (typically host root or a privileged service account), meaning all filesystem operations on the backing store execute with elevated privileges regardless of the guest caller's actual identity.

These two paths combine to create a complete bypass: the access check is skipped, and the file operation executes with the daemon's own privileged credentials.

In a user namespace context:
- The VM guest's `uid=0` may be remapped to an unprivileged host UID via user namespace configuration.
- The kernel FUSE client passes `uid=0` in `fuse_in_header.uid`.
- virtiofsd treats this as trusted host root, granting full access and performing operations with its own elevated credentials.

This is directly analogous to CVE-2022-0358, where virtiofsd failed to properly handle supplementary groups, allowing a guest process to access files via group permissions that should not have applied. The same trust model flaw — treating guest-provided credentials as authoritative without namespace verification — applies here to the UID path.

## PoC

```bash
# Host: start virtiofsd with a shared directory
virtiofsd --socket-path=/tmp/vhostqemu \
  --shared-dir=/srv/shared \
  --sandbox=chroot

# In the shared directory, create a restricted file
echo "host secret" > /srv/shared/secret.txt
chown 500:500 /srv/shared/secret.txt
chmod 600 /srv/shared/secret.txt
```

Inside the guest VM:

```c
#include <stdio.h>
#include <fcntl.h>
#include <unistd.h>
#include <errno.h>
#include <string.h>

int main(void) {
    const char *path = "/mnt/shared/secret.txt";
    int fd = open(path, O_RDONLY);
    printf("uid=%d open(%s): fd=%d errno=%s\n",
           getuid(), path, fd, fd >= 0 ? "success" : strerror(errno));
    if (fd >= 0) close(fd);
    return 0;
}
```

Results from within guest:

```
uid=500  open: fd=3  errno=success            # file owner — correct
uid=1000 open: fd=-1 errno=Permission denied  # other user — correct
uid=0    open: fd=3  errno=success            # root bypass — VULNERABLE
```

When the guest `uid=0` is namespace-remapped to an unprivileged host UID, the bypass still occurs.

## Impact

virtiofsd is the reference virtio-fs daemon for QEMU/KVM virtual machines, providing high-performance shared filesystem access between host and guest. It is used in:

- **Cloud infrastructure:** VM-based workloads sharing host directories for data exchange, configuration injection, and log collection.
- **Kata Containers / confidential VMs:** Where guest isolation is a primary security boundary, namespace remapping is expected to limit guest root's host-side privileges.
- **Development environments:** Shared source code directories between host and guest VMs.

The combination of skipped permission checks (Path 1) and unswitched credentials (Path 2) means a guest `uid=0` process can:
- Read and write any file on the shared directory regardless of ownership and permissions.
- Modify files belonging to other guest users or the host.
- Potentially escalate to host-level access if the shared directory contains sensitive host configuration or credentials.

This vulnerability has a direct precedent: **CVE-2022-0358** addressed a related flaw where virtiofsd failed to drop supplementary groups when switching credentials, allowing unauthorized group-based access. The UID bypass described here is a more fundamental version of the same design flaw.

## Suggested Fix

Always perform credential switching and permission checks regardless of UID:

In `src/passthrough/credentials.rs`:
```rust
// Always switch credentials to match the requesting context
let change_uid = self.uid != current_uid;
let change_gid = self.gid != current_gid;
```

In `src/passthrough/mod.rs`:
```rust
// Remove the uid.is_root() bypass, always evaluate permissions
fn do_access(&self, ctx: &Context, inode: Inode, mask: u32) -> io::Result<()> {
    // Perform permission check for all UIDs
    let st = self.stat(inode)?;
    check_permissions(ctx.uid, ctx.gid, st, mask)?;
    Ok(())
}
```

This ensures that namespace-remapped `uid=0` is treated as the unprivileged user it actually is, consistent with the fix approach taken for CVE-2022-0358.

---

**Full PoC and scripts**: [GitHub Repository](https://github.com/APEvul-cyber/FUSE_virtiofsd_vul/tree/main/FUSE_IN_HEADER_uid_response)
