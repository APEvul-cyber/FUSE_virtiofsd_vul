# uid==0 bypasses do_access and credential switch

Guest/userns root is still uid 0 in FUSE headers. Please use the mapped host UID.