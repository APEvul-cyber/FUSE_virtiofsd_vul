# do_access() and credential switching unconditionally bypass checks for uid==0

virtiofsd skips permission checks and credential switching when `fuse_in_header.uid == 0` in two code paths. In user namespace deployments (QEMU/KVM with guest userns remapping, Kata Containers), a guest process running as namespace-local `uid=0` (mapped to an unprivileged host UID) triggers both bypasses and gains unrestricted access to all files on the shared directory.

This is directly analogous to CVE-2022-0358, which addressed a similar credential-handling flaw in virtiofsd for supplementary groups.

## Steps to Reproduce

1. Start virtiofsd on the host:

```bash
virtiofsd --socket-path=/tmp/vhostqemu \
  --shared-dir=/srv/shared \
  --sandbox=chroot
```

2. Create a restricted file in the shared directory:

```bash
echo "confidential" > /srv/shared/secret.txt
chown 500:500 /srv/shared/secret.txt
chmod 600 /srv/shared/secret.txt
```

3. Boot a QEMU/KVM guest with virtiofs mount and user namespace remapping.

4. Inside the guest, as `uid=0`:

```bash
cat /mnt/shared/secret.txt
# Succeeds — should be denied
```

5. As a non-root guest user:

```bash
su -s /bin/sh nobody -c "cat /mnt/shared/secret.txt"
# Correctly denied
```

## Expected Behavior

Guest `uid=0` (mapped to an unprivileged host UID) should be subject to permission checks on the shared directory and denied access to files owned by other UIDs with mode `600`.

## Actual Behavior

Guest `uid=0` bypasses all permission checks and the daemon does not switch credentials, so all file operations execute with virtiofsd's own privileged credentials. Full read/write access is granted to all files on the shared directory.

## Affected Code

**Path 1 — `src/passthrough/mod.rs`, `do_access()`:**

```rust
if !ctx.uid.is_root() {
    // ... permission check only runs for non-root ...
}
```

**Path 2 — `src/passthrough/credentials.rs`, `UnixCredentials`:**

```rust
let change_uid = !self.uid.is_root() && self.uid != current_uid;
// uid==0: change_uid is false, setreuid() is never called
```

## Suggested Fix

Remove the `is_root()` bypass from both paths:

In `src/passthrough/credentials.rs`:
```rust
let change_uid = self.uid != current_uid;
let change_gid = self.gid != current_gid;
```

In `src/passthrough/mod.rs`:
```rust
// Always perform permission checks regardless of UID
fn do_access(&self, ctx: &Context, inode: Inode, mask: u32) -> io::Result<()> {
    let st = self.stat(inode)?;
    check_permissions(ctx.uid, ctx.gid, st, mask)?;
    Ok(())
}
```

This is consistent with the approach taken for CVE-2022-0358 and ensures namespace-remapped `uid=0` does not inherit host-root privileges.

---

**Full PoC and scripts**: [GitHub Repository](https://github.com/APEvul-cyber/FUSE_virtiofsd_vul/tree/main/FUSE_IN_HEADER_uid_response)
