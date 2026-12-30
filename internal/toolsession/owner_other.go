//go:build !unix

package toolsession

import "os"

func ownedByServer(_ os.FileInfo, _ uint32) bool { return false }
