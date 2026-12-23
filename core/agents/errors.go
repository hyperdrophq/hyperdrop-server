package agents

// CodedError is an error a caller can switch on by Code (a stable string
// such as "config-changed" or "config-unreadable") while still having a
// human-readable Message.
type CodedError struct {
	Code    string
	Message string
}

func (e *CodedError) Error() string { return e.Message }
