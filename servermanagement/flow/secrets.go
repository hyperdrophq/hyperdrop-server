package flow

import "context"

// secretNoteKey keys the note a context carries (WithSecretNote).
type secretNoteKey struct{}

// WithSecretNote is ctx carrying note, which a run calls (NoteSecret) with
// each secret value it creates or learns on the way, such as the admin
// password it seeds or the session token it signs in with, so whoever
// started the run can keep that value out of everything it shows publicly.
func WithSecretNote(ctx context.Context, note func(string)) context.Context {
	return context.WithValue(ctx, secretNoteKey{}, note)
}

// NoteSecret hands s to the note ctx carries, if any. An empty s notes
// nothing.
func NoteSecret(ctx context.Context, s string) {
	if s == "" {
		return
	}
	if note, ok := ctx.Value(secretNoteKey{}).(func(string)); ok && note != nil {
		note(s)
	}
}
