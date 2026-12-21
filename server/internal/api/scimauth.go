package api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"io"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"

	"hyperdrop/server/internal/metadb"
	"hyperdrop/server/internal/scim"
)

// The SCIM endpoint's gate (scim.go serves behind it). A company login's
// directory pushes its people and groups to /scim/v2 with the one token an
// administrator minted for it; the server keeps that token's SHA-256 alone
// (scimTokenHash) and reads no cookie, HyperDrop token or X-HyperDrop-Client
// on these routes.
const (
	// scimGuessPrefix starts the key a wrong or missing SCIM token counts
	// under on the login lockout, per address (addrKey): the callback
	// lockout's limits, 10 an hour, then 12 hours. The right token is
	// compared and admitted from a locked address all the same: a provider
	// sends from addresses its other tenants share, so a lock that refused
	// it would let any of them shut this server's directory out, while a
	// guess at a 256-bit token never succeeds. A served request leaves the
	// count as it is, so others sharing the address cannot slip guesses in
	// between the provider's requests. A mint forgets every such key
	// (pwLimiter.forgetPrefix).
	scimGuessPrefix = "scim:"
	// scimRateDefault is the requests a second one login's token is served
	// (h.scimRate), and the burst it may spend at once.
	scimRateDefault = 20
	// scimWaitersMax is the requests that may wait for one login's token at
	// once (scimAuth); the next is refused at once.
	scimWaitersMax = 20
	// scimTokenPrefix starts every SCIM token the server mints; a bare
	// Authorization value (Okta's Header mode, which sends what the
	// administrator pasted with no scheme) is read as a token only when it
	// starts with it.
	scimTokenPrefix = "hdscim_"
	// scimTokenMax is the longest token value the endpoint reads; a longer
	// one is a wrong guess, refused before it is hashed. A minted token is
	// far shorter.
	scimTokenMax = 256
	// scimGuessTarget is what a wrong token is recorded as aimed at.
	scimGuessTarget = "scim-token"
)

// scimStore is the storage the SCIM endpoint reads and writes: the
// *metadb.DB, or a test's wrapper over it.
type scimStore interface {
	SCIMTokenHolder() (providerID, hash string, err error)
	TouchSCIM(providerID string, now time.Time) error
	LoginProvider(id string) (metadb.LoginProvider, error)
	// The writes take held, the hash of the token the request carried
	// (scimHeld), and commit only while the login still holds it.
	SCIMCreateUser(providerID string, in metadb.SCIMUserInput, now time.Time, held metadb.SCIMHeld) (metadb.SCIMUser, metadb.SCIMEffect, error)
	SCIMUpdateUser(providerID, id string, change func(*metadb.SCIMUserInput) error, now time.Time, held metadb.SCIMHeld) (metadb.SCIMUser, metadb.SCIMEffect, error)
	SCIMDeleteUser(providerID, id string, now time.Time, held metadb.SCIMHeld) (metadb.SCIMEffect, error)
	SCIMUser(providerID, id string) (metadb.SCIMUser, error)
	SCIMUsers(providerID string, f metadb.SCIMFilter, start, count int) ([]metadb.SCIMUser, int, error)
	SCIMCreateGroup(providerID string, in metadb.SCIMGroupInput, now time.Time, held metadb.SCIMHeld) (metadb.SCIMGroup, metadb.SCIMEffect, error)
	SCIMUpdateGroup(providerID, id string, change func(*metadb.SCIMGroupInput) error, now time.Time, held metadb.SCIMHeld) (metadb.SCIMGroup, metadb.SCIMEffect, error)
	SCIMPatchGroupMembers(providerID, id string, p scim.MemberPatch, members bool, now time.Time, held metadb.SCIMHeld) (metadb.SCIMGroup, metadb.SCIMEffect, error)
	SCIMDeleteGroup(providerID, id string, now time.Time, held metadb.SCIMHeld) (metadb.SCIMEffect, error)
	SCIMGroup(providerID, id string, members bool) (metadb.SCIMGroup, error)
	SCIMGroups(providerID string, f metadb.SCIMFilter, start, count int, members bool) ([]metadb.SCIMGroup, int, error)
}

// scimDB is the store the endpoint uses, and the administrator's SCIM routes
// read their answers from once a write has committed: h.scimStore when a
// test set one, else the database.
func (h *handler) scimDB() scimStore {
	if h.scimStore != nil {
		return h.scimStore
	}
	return h.db
}

// scimNow is the endpoint's clock: h.scimClock when a test set one, else
// the wall clock.
func (h *handler) scimNow() time.Time {
	if h.scimClock != nil {
		return h.scimClock()
	}
	return time.Now()
}

// scimWaitMax is the longest a request waits for its login's token
// (scimAuth) before it is refused.
const scimWaitMax = time.Second

// newSCIMLimiter is h.scimRate: each login's token served
// scimRatePerSecond requests a second, with a burst of as many and never
// less than one.
func newSCIMLimiter() *createLimiter {
	r := scimRatePerSecond()
	return newTokenLimiter(max(r, 1), r*3600)
}

// waitSCIM waits d for a request's token, or until ctx ends, which it
// answers: h.scimWait when a test set one, else the wall clock.
func (h *handler) waitSCIM(ctx context.Context, d time.Duration) error {
	if h.scimWait != nil {
		return h.scimWait(ctx, d)
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// scimTokenHash is how the server keeps a SCIM token: its SHA-256, in hex.
func scimTokenHash(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// scimPresented is the token r carries: the credential of an Authorization
// value "Bearer <token>" (the scheme in any case), or the whole value when
// it starts with scimTokenPrefix. ok is false when r carries neither.
func scimPresented(r *http.Request) (token string, ok bool) {
	v := strings.TrimSpace(r.Header.Get("Authorization"))
	if scheme, cred, found := strings.Cut(v, " "); found && strings.EqualFold(scheme, "Bearer") {
		cred = strings.TrimSpace(cred)
		return cred, cred != ""
	}
	if strings.HasPrefix(v, scimTokenPrefix) {
		return v, true
	}
	return "", false
}

// scimUnauthorized answers 401 in SCIM's shape.
func scimUnauthorized(w http.ResponseWriter) {
	w.Header().Set("WWW-Authenticate", `Bearer realm="scim"`)
	scim.WriteError(w, &scim.Error{Status: http.StatusUnauthorized,
		Detail: "the token is missing or not this server's SCIM token"})
}

// scimAuth admits a request to the SCIM endpoint and hands it to next with
// the login whose token it carries, in this order: the token
// (scimPresented), whose SHA-256 is compared in constant time with the one a
// login holds (SCIMTokenHolder), a missing, wrong or overlong
// (scimTokenMax) one being 401 and a guess counted on the address's key
// (scimGuessPrefix) unless the key is already locked; the login's bucket on
// h.scimRate, where a request with no token left waits for the next one
// (h.scimRate.reserve) up to scimWaitMax, at most scimWaitersMax at once, and
// one that would wait longer or past that cap is 429 with Retry-After (in
// whole seconds rounded up) at once, while one whose context ends while it
// waits is answered nothing and gives its token back; the body, read up to
// scim.MaxBody (413), only once the wait is over;
// and the login's last request stamped (TouchSCIM). The request's context
// carries the hash of the token it was admitted under (scimHeld), which
// every write passes on so that it commits only while the login still
// holds that token. The right token never
// takes a guess, so no number of requests carrying it at once refuses one.
// Every answer carries Cache-Control: no-store and every refusal is in
// SCIM's shape.
func (h *handler) scimAuth(next func(w http.ResponseWriter, r *http.Request, providerID string)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		now := h.scimNow()
		db := h.scimDB()
		providerID, hash, match, err := scimMatch(db, r)
		if err != nil {
			log.Printf("scim: reading the token: %v", err)
			scim.WriteError(w, &scim.Error{Status: http.StatusInternalServerError})
			return
		}
		if !match {
			if att, _, ok := h.limits.login.admit(now, scimGuessPrefix+addrKey(clientIP(r))); ok {
				att.failed(scimGuessTarget)
			}
			scimUnauthorized(w)
			return
		}
		wait, release, retry, ok := h.scimRate.reserve(providerID, now, scimWaitMax, scimWaitersMax)
		if !ok {
			seconds := int((retry + time.Second - 1) / time.Second)
			w.Header().Set("Retry-After", strconv.Itoa(max(seconds, 1)))
			scim.WriteError(w, &scim.Error{Status: http.StatusTooManyRequests,
				Detail: "too many requests: wait as Retry-After says and send it again"})
			return
		}
		if release != nil {
			err := h.waitSCIM(r.Context(), wait)
			release(err == nil)
			if err != nil {
				return
			}
			now = h.scimNow()
		}
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, scim.MaxBody))
		if err != nil {
			var tooBig *http.MaxBytesError
			if errors.As(err, &tooBig) {
				scim.WriteError(w, &scim.Error{Status: http.StatusRequestEntityTooLarge,
					Detail: "the body is larger than 1 MiB"})
				return
			}
			scim.WriteError(w, &scim.Error{Status: http.StatusBadRequest, Type: "invalidSyntax",
				Detail: "the body could not be read"})
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
		r = r.WithContext(context.WithValue(r.Context(), scimHeldKey{}, hash))
		if err := db.TouchSCIM(providerID, now); errors.Is(err, metadb.ErrNoSuchProvider) {
			scimUnauthorized(w)
			return
		} else if err != nil {
			log.Printf("scim: stamping the last request of login %s: %v", providerID, err)
		}
		next(w, r, providerID)
	}
}

// scimMatch reports whether r carries the SCIM token a login holds, which
// login, and the token's hash: a request with no token, or one longer than
// scimTokenMax, reads nothing; err is a failure to read the token held, a
// login holding none being no match.
func scimMatch(db scimStore, r *http.Request) (providerID, hash string, match bool, err error) {
	token, ok := scimPresented(r)
	if !ok || len(token) > scimTokenMax {
		return "", "", false, nil
	}
	providerID, held, err := db.SCIMTokenHolder()
	if errors.Is(err, metadb.ErrNoSCIMToken) {
		return "", "", false, nil
	}
	if err != nil {
		return "", "", false, err
	}
	if subtle.ConstantTimeCompare([]byte(scimTokenHash(token)), []byte(held)) != 1 {
		return "", "", false, nil
	}
	return providerID, held, true, nil
}

// scimHeldKey is the context key of the token hash scimAuth admitted a
// request under.
type scimHeldKey struct{}

// scimHeld names the token scimAuth admitted r under; for a request it did
// not admit it names none, which every SCIM write refuses.
func scimHeld(r *http.Request) metadb.SCIMHeld {
	hash, _ := r.Context().Value(scimHeldKey{}).(string)
	return metadb.HeldToken(hash)
}

// scimBase is the address of the SCIM endpoint as a client reaches it:
// <the company login's origin>/scim/v2 (loginBase), or, on a server that
// serves no domain, the origin the request came to.
func scimBase(r *http.Request, h *handler) string {
	if base := h.loginBase(); base != "" {
		return base + "/scim/v2"
	}
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	return scheme + "://" + r.Host + "/scim/v2"
}
