package api

import "net/http"

// A text drop is one text file: the note the app or the CLI published. It
// opens as that file, so it takes no entry, gallery or listing; it holds that
// file alone, so a second path is refused; and it keeps that file, so a delete
// is refused. Replacing the file (?replaces=, ?replaceAll=1) is the one
// content change it takes, which is how a sent link survives an edit.

// textDropRefusal answers whether an upload of rel into v is refused for
// being a second file of a text drop. replacing is true when the request
// carries ?replaces= or ?replaceAll=1, which hands the old file's place to
// the new one. An empty code means the upload may proceed.
func textDropRefusal(v dropView, rel string, replacing bool) (code, msg string) {
	if !v.Text || replacing {
		return "", ""
	}
	for _, f := range v.Files {
		if f.Path != rel {
			return "text-drop", "a text drop holds one file: replace it rather than adding " + rel
		}
	}
	return "", ""
}

// refuseTextDrop writes the 409 and reports whether the handler should stop.
func refuseTextDrop(w http.ResponseWriter, v dropView, rel string, replacing bool) bool {
	code, msg := textDropRefusal(v, rel, replacing)
	if code == "" {
		return false
	}
	writeErrorCode(w, http.StatusConflict, code, msg)
	return true
}
