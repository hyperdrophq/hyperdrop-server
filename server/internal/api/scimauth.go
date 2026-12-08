package api

import (
	"bytes"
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
	// lockout's limits, 10 an hour, then 12 hours. A mint forgets every
	// such key (pwLimiter.forgetPrefix), so a rotated token is admitted at
	// once from an address the old one locked out.
	scimGuessPrefix = "scim:"
	// scimRateDefault is the requests a second one login's token is served
	// (h.scimRate), and the burst it may spend at once.
	scimRateDefault = 20
	// scimTokenPrefix starts every SCIM token the server mints; a bare
	// Authorization value (Okta's Header mode, which sends what the
	// administrator pasted with no scheme) is read as a token only when it
	// starts with it.
	scimTokenPrefix = "hdscim_"
	// scimGuessTarget is what a wrong token is recorded as aimed at.
	scimGuessTarget = "scim-token"
)

// scimStore is the storage the SCIM endpoint reads and writes: the
// *metadb.DB, or a test's wrapper over it.
type scimStore interface {
	SCIMTokenHolder() (providerID, hash string, err error)
	TouchSCIM(providerID string, now time.Time) error
	LoginProvider(id string) (metadb.LoginProvider, error)
	SCIMCreateUser(providerID string, in metadb.SCIMUserInput, now time.Time) (metadb.SCIMUser, metadb.SCIMEffect, error)
	SCIMUpdateUser(providerID, id string, change func(*metadb.SCIMUserInput) error, now time.Time) (metadb.SCIMUser, metadb.SCIMEffect, error)
	SCIMDeleteUser(providerID, id string, now time.Time) (metadb.SCIMEffect, error)
	SCIMUser(providerID, id string) (metadb.SCIMUser, error)
	SCIMUsers(providerID string, f metadb.SCIMFilter, start, count int) ([]metadb.SCIMUser, int, error)
	SCIMCreateGroup(providerID string, in metadb.SCIMGroupInput, now time.Time) (metadb.SCIMGroup, metadb.SCIMEffect, error)
	SCIMUpdateGroup(providerID, id string, change func(*metadb.SCIMGroupInput) error, now time.Time) (metadb.SCIMGroup, metadb.SCIMEffect, error)
	SCIMDeleteGroup(providerID, id string, now time.Time) (metadb.SCIMEffect, error)
	SCIMGroup(providerID, id string, members bool) (metadb.SCIMGroup, error)
	SCIMGroups(providerID string, f metadb.SCIMFilter, start, count int, members bool) ([]metadb.SCIMGroup, int, error)
}

// scimDB is the store the endpoint uses: h.scimStore when a test set one,
// else the database.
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
// the login whose token it carries, in this order: the address's key on the
// login lockout (scimGuessPrefix; blocked → 401 with no comparison); the
// token (scimPresented), whose SHA-256 is compared in constant time with
// the one a login holds (SCIMTokenHolder), a missing or wrong one being 401
// and a wrong guess on the key; the login's bucket on h.scimRate (429 with
// Retry-After); the body, read up to scim.MaxBody (413); and the login's
// last request stamped (TouchSCIM). Every answer carries Cache-Control:
// no-store and every refusal is in SCIM's shape.
func (h *handler) scimAuth(next func(w http.ResponseWriter, r *http.Request, providerID string)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		now := h.scimNow()
		att, _, ok := h.limits.login.admit(now, scimGuessPrefix+addrKey(clientIP(r)))
		if !ok {
			scimUnauthorized(w)
			return
		}
		defer att.abandon()
		token, ok := scimPresented(r)
		if !ok {
			att.failed(scimGuessTarget)
			scimUnauthorized(w)
			return
		}
		db := h.scimDB()
		providerID, hash, err := db.SCIMTokenHolder()
		if err != nil && !errors.Is(err, metadb.ErrNoSCIMToken) {
			log.Printf("scim: reading the token: %v", err)
			scim.WriteError(w, &scim.Error{Status: http.StatusInternalServerError})
			return
		}
		presented := scimTokenHash(token)
		if err != nil || subtle.ConstantTimeCompare([]byte(presented), []byte(hash)) != 1 {
			att.failed(scimGuessTarget)
			scimUnauthorized(w)
			return
		}
		if retry, ok := h.scimRate.allow(providerID, now); !ok {
			seconds := int(retry.Round(time.Second) / time.Second)
			w.Header().Set("Retry-After", strconv.Itoa(max(seconds, 1)))
			scim.WriteError(w, &scim.Error{Status: http.StatusTooManyRequests,
				Detail: "too many requests: wait as Retry-After says and send it again"})
			return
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
		if err := db.TouchSCIM(providerID, now); errors.Is(err, metadb.ErrNoSuchProvider) {
			scimUnauthorized(w)
			return
		} else if err != nil {
			log.Printf("scim: stamping the last request of login %s: %v", providerID, err)
		}
		next(w, r, providerID)
	}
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
