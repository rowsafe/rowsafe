package pglog

// fileID folds a Windows file's volume serial number and 64-bit file
// index into one number for Position.Inode (the volume in the top bits:
// two files on different volumes rarely share an index, and a mix-up only
// makes the reader start the file again).
func fileID(volume, indexHigh, indexLow uint32) uint64 {
	idx := uint64(indexHigh)<<32 | uint64(indexLow)
	return idx ^ uint64(volume)<<40
}
