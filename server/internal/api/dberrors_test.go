package api

import (
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"strings"
	"testing"

	"hyperdrop/server/internal/metadb"
	"hyperdrop/server/internal/sharefs"
)

// refusalOf is the one table from an error to a route's answer. These pin
// the rows a client branches on, so a sentinel that loses its code is a red
// test rather than a client that silently stops recognizing a refusal.
func TestRefusalOfMapsEverySentinelItOwns(t *testing.T) {
	for _, tc := range []struct {
		err    error
		status int
		code   string
	}{
		{metadb.ErrNotFound, http.StatusNotFound, "not-found"},
		{sharefs.ErrNotFound, http.StatusNotFound, "not-found"},
		{sharefs.ErrNoStage, http.StatusNotFound, "no-such-publish"},
		{sharefs.ErrStageFull, http.StatusConflict, "publish-limit"},
		{sharefs.ErrStageCommitting, http.StatusConflict, "conflict"},
		{metadb.ErrQuota, http.StatusInsufficientStorage, "quota"},
		{metadb.ErrPathTaken, http.StatusBadRequest, "path-taken"},
		{metadb.ErrTextShare, http.StatusConflict, "text-share"},
		{metadb.ErrUserNotFound, http.StatusNotFound, "user-not-found"},
		{metadb.ErrExists, http.StatusConflict, "user-exists"},
		{metadb.ErrBadName, http.StatusBadRequest, "bad-name"},
		{metadb.ErrBadCredentials, http.StatusUnauthorized, "bad-credentials"},
		{metadb.ErrInactive, http.StatusForbidden, "account-disabled"},
		{metadb.ErrTOTPRequired, http.StatusUnauthorized, "totp-required"},
		{metadb.ErrTOTPInvalid, http.StatusUnauthorized, "totp-invalid"},
		{metadb.ErrTOTPNotPending, http.StatusConflict, "totp-not-pending"},
		{metadb.ErrTOTPAlreadyOn, http.StatusConflict, "totp-already-on"},
		{metadb.ErrTOTPOff, http.StatusConflict, "totp-off"},
		{metadb.ErrProviderBound, http.StatusConflict, "provider-bound"},
		{metadb.ErrSharingPaused, http.StatusConflict, "sharing-paused"},
		{metadb.ErrBuiltinGroup, http.StatusConflict, "builtin-group"},
		{metadb.ErrLoginExpired, http.StatusGone, "login-expired"},
		{metadb.ErrProviderNotReady, http.StatusConflict, "provider-not-ready"},
		{metadb.ErrNoAccess, http.StatusForbidden, "no-access"},
		{metadb.ErrNoSuchProvider, http.StatusNotFound, "not-found"},
		{metadb.ErrIdentityTaken, http.StatusConflict, "identity-taken"},
		{metadb.ErrNoSuchIdentity, http.StatusNotFound, "not-found"},
		{metadb.ErrProviderExists, http.StatusConflict, "provider-exists"},
		{metadb.ErrProviderInUse, http.StatusConflict, "provider-in-use"},
		{metadb.ErrTenantMismatch, http.StatusConflict, "tenant-mismatch"},
		{metadb.ErrNoSuchPick, http.StatusNotFound, "not-found"},
		{metadb.ErrSignInOff, http.StatusConflict, "sign-in-off"},
		{metadb.ErrNotAllowed, http.StatusForbidden, "not-allowed"},
		{metadb.ErrGrantInbox, http.StatusConflict, "not-allowed"},
		{metadb.ErrGroupFollows, http.StatusConflict, "not-allowed"},
		{metadb.ErrNotFollowable, http.StatusConflict, "builtin-group"},
		{metadb.ErrNotFollowing, http.StatusConflict, "conflict"},
		{metadb.ErrBadRequest, http.StatusBadRequest, ""},
		{errors.New("disk on fire"), http.StatusInternalServerError, ""},
	} {
		r := refusalOf(fmt.Errorf("wrapped: %w", tc.err))
		if r.status != tc.status || r.code != tc.code {
			t.Errorf("%v = %d %q, want %d %q", tc.err, r.status, r.code, tc.status, tc.code)
		}
	}
}

// A right the caller lacks on a share they view, and a grant asked on a
// Receive Inbox, each say so in a sentence a client can show as it is.
func TestNotAllowedSaysWhy(t *testing.T) {
	for err, msg := range map[error]string{
		metadb.ErrNotAllowed: "You don't have permission to do that on this share.",
		metadb.ErrGrantInbox: "A Receive Inbox can't be shared with people.",
	} {
		if r := refusalOf(err); r.msg != msg {
			t.Errorf("%v answers %q, want %q", err, r.msg, msg)
		}
	}
}

// The refusals of a group that follows a company login's user group each
// say what happened in a sentence a client can show as it is.
func TestAFollowedGroupsRefusalsSayWhy(t *testing.T) {
	for err, msg := range map[error]string{
		metadb.ErrGroupFollows:  "This group follows a company login's user group. Change it there.",
		metadb.ErrNotFollowable: "The Everyone group can't follow a user group.",
		metadb.ErrNotFollowing:  "This group no longer follows that user group.",
	} {
		if r := refusalOf(fmt.Errorf("wrapped: %w", err)); r.msg != msg {
			t.Errorf("%v answers %q, want %q", err, r.msg, msg)
		}
	}
}

// A refusal answers as itself, however deep a helper wrapped it.
func TestRefusalOfPassesARefusalThrough(t *testing.T) {
	err := fmt.Errorf("context: %w", refuse(http.StatusTeapot, "teapot", "short and stout"))
	r := refusalOf(err)
	if r.status != http.StatusTeapot || r.code != "teapot" || r.msg != "short and stout" {
		t.Fatalf("refusal = %+v", *r)
	}
}

// metadb names what is missing, and the message a client shows says which.
func TestWriteRefusalRelaysWhatIsMissing(t *testing.T) {
	db := testBackend(t).DB
	if _, _, err := db.CreateUser("bob", "a-long-password", metadb.RoleUser, metadb.Settings{}); err != nil {
		t.Fatal(err)
	}
	d, err := db.CreateShare(metadb.CreateOptions{Name: "x", Owner: "bob"})
	if err != nil {
		t.Fatal(err)
	}
	_, err = db.RemoveFolder(d.ID, "nope")
	w := httptest.NewRecorder()
	writeRefusal(w, err)
	if w.Code != http.StatusNotFound || !strings.Contains(w.Body.String(), `folder nope not found`) ||
		!strings.Contains(w.Body.String(), `"code":"not-found"`) {
		t.Fatalf("answer = %d %s", w.Code, w.Body)
	}
}

// An error no row names is a 500 whose text stays in the log: the client
// reads a reference to it, never the driver message or a path on the volume.
func TestAnUnmappedErrorAnswersAReferenceNotItsText(t *testing.T) {
	var logged strings.Builder
	log.SetOutput(&logged)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	rec := httptest.NewRecorder()
	writeRefusal(rec, errors.New("constraint failed: UNIQUE constraint failed: folders.share_id (1555) at /data/shares"))
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d", rec.Code)
	}
	body := rec.Body.String()
	if strings.Contains(body, "constraint") || strings.Contains(body, "/data") {
		t.Fatalf("the 500 relays the error's text: %s", body)
	}
	ref := regexp.MustCompile(`internal error \(ref ([0-9a-f]{8})\)`).FindStringSubmatch(body)
	if ref == nil {
		t.Fatalf("the 500 carries no reference: %s", body)
	}
	if !strings.Contains(logged.String(), "ref="+ref[1]+": constraint failed") {
		t.Fatalf("the log does not hold the error under its reference: %q", logged.String())
	}
}

func TestProviderBoundNamesTheProviderLabel(t *testing.T) {
	r := refusalOf(fmt.Errorf("wrapped: %w", &metadb.ProviderBoundError{Label: "Example ID"}))
	if r.status != http.StatusConflict || r.code != "provider-bound" || r.msg != "This account signs in with Example ID." {
		t.Fatalf("refusal = %+v", *r)
	}
}

func TestProviderBoundWithoutALabelNamesACompanyLogin(t *testing.T) {
	r := refusalOf(&metadb.ProviderBoundError{})
	if r.status != http.StatusConflict || r.code != "provider-bound" || r.msg != "This account signs in with a company login." {
		t.Fatalf("refusal = %+v", *r)
	}
	if r := refusalOf(metadb.ErrProviderBound); r.msg != "This account signs in with a company login." {
		t.Fatalf("bare sentinel msg = %q", r.msg)
	}
}
