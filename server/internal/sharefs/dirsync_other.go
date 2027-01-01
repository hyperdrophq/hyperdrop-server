//go:build !windows

package sharefs

// dirSyncs is whether this system can sync a directory: every commit
// syncs the directories its renames and its new directories landed in, and
// writes no row when one of those syncs fails.
const dirSyncs = true
