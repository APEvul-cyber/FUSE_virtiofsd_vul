# FUSE_virtiofsd_vul

| Dir | Issue |
|---|---|
| `create-setuid` | `do_create()` passes guest mode including S_ISUID to host `openat` |
| `uid-namespace` | uid==0 skips access check and credential switch |