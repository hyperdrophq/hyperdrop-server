package sharefs

// dirSyncs is whether this system can sync a directory. Windows opens no
// directory for a flush (FlushFileBuffers wants a file opened for writing),
// so a commit there syncs its files alone and relies on NTFS's own
// journaling of the rename.
const dirSyncs = false
