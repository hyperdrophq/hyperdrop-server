package apibase

import "hyperdrop/core/wirenames"

// WireChecked is an answer type that judges the ids, slugs and paths a server
// put in it. Unmarshal calls it once after decoding, so a value an app reads
// out of an answer has passed the server's own name rules, and a bad one
// fails the whole call with BadServerAnswerError.
//
// The one exception is an entry a server folder's own disk named: a linked
// file of a share and a name in a folder listing. Such an entry that fails the
// rules is left out of the answer (the CheckWire of its container drops it),
// and the rest of the answer decodes, because one oddly named file on a NAS
// must not hide every share or the whole folder.
//
// An empty name passes: an empty id, slug, key or path means the field was
// absent, and every caller already handles that.
type WireChecked interface {
	CheckWire() error
}

// maxShownValue bounds the part of a refused name an error carries.
const maxShownValue = 80

// BadWireName is the refusal of value as an answer's field.
func BadWireName(field, value string) error {
	if len(value) > maxShownValue {
		value = value[:maxShownValue]
	}
	return &BadServerAnswerError{Field: field, Value: value}
}

// CheckWireName refuses a name that is not empty and fails valid.
func CheckWireName(field, v string, valid func(string) bool) error {
	if v == "" || valid(v) {
		return nil
	}
	return BadWireName(field, v)
}

// CheckWireID judges an id, slug or file key as one safe token; relpaths
// are judged by the server's exact rule.
func CheckWireID(field, v string) error { return CheckWireName(field, v, wirenames.ValidToken) }

func (p LoginProvider) CheckWire() error { return CheckWireID("id", p.ID) }

func (a healthAnswer) CheckWire() error {
	for _, p := range a.LoginProviders {
		if err := p.CheckWire(); err != nil {
			return err
		}
	}
	return nil
}
