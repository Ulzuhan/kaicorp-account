//go:build unix

package toolsession

import (
	"os"
	"syscall"
)

// Los GID se comprueban tal y como los ve el proceso, dentro del contenedor.
func ownedByServer(fi os.FileInfo, gid uint32) bool {
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && uint32(st.Uid) == uint32(os.Geteuid()) && (gid == 0 || uint32(st.Gid) == gid)
}
