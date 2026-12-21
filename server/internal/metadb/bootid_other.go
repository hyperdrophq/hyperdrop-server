//go:build !linux && !darwin

package metadb

// kernelBootID answers "" on a system this build reads no boot id from, so
// a stop without a clean close is always checked there. A variable so a
// test can stand in for a boot.
var kernelBootID = func() string { return "" }
