package slack

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"time"
)

// Event is the subset of Slack's notification needed to request a membership
// check. Slack can add fields, including profile data we never store.
type Event struct {
	Type      string `json:"type"`
	Challenge string `json:"challenge"`
	Team      string `json:"team_id"`
	EventID   string `json:"event_id"`
	Event     struct {
		Type string `json:"type"`
		User struct {
			ID string `json:"id"`
		} `json:"user"`
	} `json:"event"`
}

// ErrEventSignature means the notification was unsigned, stale or invalid.
var ErrEventSignature = errors.New("slack: invalid event signature")

// ParseSignedEvent authenticates the original request before decoding any fields.
func ParseSignedEvent(headers http.Header, body []byte, secret string, now time.Time) (Event, error) {
	if !validSlackSignature(headers, body, secret, now) {
		return Event{}, ErrEventSignature
	}
	var event Event
	err := json.Unmarshal(body, &event)
	return event, err
}

// Slack signs the exact bytes, including whitespace, with a separate
// per-app signing secret. Never trust a token or membership in the JSON.
func validSlackSignature(headers http.Header, body []byte, secret string, now time.Time) bool {
	stamp, sig := headers.Values("X-Slack-Request-Timestamp"), headers.Values("X-Slack-Signature")
	if secret == "" || len(stamp) != 1 || len(sig) != 1 || len(sig[0]) != len("v0=")+2*sha256.Size {
		return false
	}
	seconds, err := strconv.ParseInt(stamp[0], 10, 64)
	if err != nil || seconds < now.Unix()-300 || seconds > now.Unix()+300 {
		return false
	}
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte("v0:" + stamp[0] + ":"))
	mac.Write(body)
	return hmac.Equal([]byte(sig[0]), []byte("v0="+hex.EncodeToString(mac.Sum(nil))))
}
