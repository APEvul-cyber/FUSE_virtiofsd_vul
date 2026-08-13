# do_create: guest mode S_ISUID is applied on the host

Please strip setuid/setgid from FUSE_CREATE mode before `openat`.