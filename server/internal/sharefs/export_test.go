package sharefs

// StageOwner answers the username publish pid on the share counts against,
// read from its owner file. ErrNoStage when the publish is not open there.
func (f *FS) StageOwner(id, pid string) (string, error) {
	o, err := f.stageOwnerFile(id, pid)
	return o.Owner, err
}
