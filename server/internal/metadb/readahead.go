package metadb

import (
	"io"
	"os"
	"sync"
)

// readAheadMin is the smallest file worth reading ahead: a smaller one is
// checked in well under a second either way. A variable so a test can read
// a small file ahead.
var readAheadMin int64 = 256 << 20

// readAheadWorkers is how many ranges of the file are read at once.
const readAheadWorkers = 4

// readAhead reads the whole file once, in order, readAheadWorkers ranges at
// a time, and answers whether it did. quick_check reads the file a page at
// a time in tree order, which a cache that does not hold the file serves at
// the disk's random-read speed; after this pass the check reads from memory.
// It reads only a file of readAheadMin or more that the memory at hand
// (availableMemory) holds with a tenth to spare: a larger one would push
// its own first pages out again before the check reached them. Whatever a
// reader meets, the check that follows is the verdict.
func readAhead(path string) bool {
	fi, err := os.Stat(path)
	if err != nil || fi.Size() < readAheadMin {
		return false
	}
	size := fi.Size()
	if mem := availableMemory(); mem <= 0 || size+size/10 > mem {
		return false
	}
	span := size/readAheadWorkers + 1
	var wg sync.WaitGroup
	for off := int64(0); off < size; off += span {
		wg.Go(func() {
			f, err := os.Open(path)
			if err != nil {
				return
			}
			defer f.Close()
			io.CopyBuffer(io.Discard, io.NewSectionReader(f, off, span), make([]byte, 1<<20))
		})
	}
	wg.Wait()
	return true
}
