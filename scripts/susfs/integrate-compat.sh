#!/usr/bin/env bash
# SUSFS 50_ patch references legacy KernelSU preinit/sucompat entry points.
# Some modern root engines do not provide these hooks; provide weak inert
# fallbacks so their own strong implementations (when present) always win.
set -euo pipefail

KSU_DIR="${1:?root-manager checkout}"
KBUILD="$KSU_DIR/kernel/Kbuild"
SOURCE="$KSU_DIR/kernel/susfs_compat.c"

[ -f "$KBUILD" ] || { echo "[!] missing root-manager kernel/Kbuild: $KBUILD" >&2; exit 1; }

cat > "$SOURCE" <<'EOF'
#include <linux/compiler.h>
#include <linux/errno.h>

struct filename;
struct user_arg_ptr;

/* The modern driver owns exec/SU handling; SUSFS's legacy hooks are optional. */
int __weak ksu_setup_preinit_file(struct filename **filename_ptr,
                                 struct user_arg_ptr *argv_user)
{
	return -EINVAL;
}

int __weak ksu_preinit_handle_post_execveat(int *fd,
					    struct filename **filename_ptr,
					    void *argv_user, void *envp_user,
					    int *flags, int *retval,
					    int *preinit_fd)
{
	return 0;
}

int __weak ksu_handle_post_execveat_sucompat(int *fd,
					     struct filename **filename_ptr,
					     void *argv, void *envp,
					     int *flags, int *retval)
{
	return 0;
}
EOF

if ! grep -qF 'kernelsu-objs += susfs_compat.o' "$KBUILD"; then
  printf '\nkernelsu-objs += susfs_compat.o\n' >> "$KBUILD"
fi

grep -qF 'kernelsu-objs += susfs_compat.o' "$KBUILD" || {
  echo "[!] failed to wire SUSFS compatibility object into Kbuild" >&2
  exit 1
}
echo "[+] SUSFS legacy preinit/sucompat weak compatibility hooks wired"
