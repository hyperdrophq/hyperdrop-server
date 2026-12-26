package apibase

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// DDNSInfo reports the server connection or its pending account approval.
type DDNSInfo struct {
	Configured bool            `json:"configured"`
	Enrollment *DDNSEnrollment `json:"enrollment,omitempty"`
	Name       string          `json:"name"`
	FQDN       string          `json:"fqdn"`
	LastUpdate int64           `json:"lastUpdate,omitempty"`
	LastIP     string          `json:"lastIP,omitempty"`
	LastError  string          `json:"lastError,omitempty"`
	// LastClaimError is the registry's answer to this server's most recent
	// claim while no name is published: its approval prompt before the owner
	// approves, and afterwards the sentence saying why the first publication
	// is held back and until when.
	LastClaimError string `json:"lastClaimError,omitempty"`
}

type DDNSEnrollment struct {
	ApprovalURL string `json:"approvalURL"`
	ExpiresAt   int64  `json:"expiresAt"`
}

// GetDDNS reports the server's free-name state.
func (c *Client) GetDDNS(ctx context.Context) (DDNSInfo, error) {
	var d DDNSInfo
	err := c.Do(ctx, "GET", "api/ddns", true, nil, &d)
	return d, err
}

// ChooseDDNS starts or completes an account-approved domain connection. A
// non-empty stepUp needs server 1.4 and is verified by the server.
func (c *Client) ChooseDDNS(ctx context.Context, name string, stepUp StepUp) (DDNSInfo, error) {
	var d DDNSInfo
	err := c.Do(ctx, "PUT", "api/ddns", true, stepUp.With(map[string]any{"name": name}), &d)
	return d, TOTPErr(err)
}

// NamesBaseURL is the deployed free-names service.
const NamesBaseURL = "https://api.gethyperdrop.com"

// Availability is GET /v1/available's answer.
type Availability struct {
	Available bool           `json:"available"`
	Reason    string         `json:"reason,omitempty"`
	Claimable *Claimability  `json:"claimable,omitempty"`
	Policy    map[string]any `json:"policy,omitempty"`
}

type Claimability struct {
	OK             bool   `json:"ok"`
	Reason         string `json:"reason,omitempty"`
	RetryAfter     int64  `json:"retryAfter,omitempty"`
	NamesAvailable int    `json:"namesAvailable"`
}

// PublicIP is GET /v1/ip's answer: the IPv4 address the names service
// observed for this connection.
type PublicIP struct {
	IP string `json:"ip"`
}

// namesHTTPTimeout bounds a call to the names service, which is not the
// hyperdrop server and so does not go through Client.do.
const namesHTTPTimeout = 20 * time.Second

// namesClient is the plain HTTP client every names-service call uses.
var namesClient = &http.Client{Timeout: namesHTTPTimeout}

// CheckName asks the names service whether name is free to claim.
func CheckName(ctx context.Context, base, name string) (Availability, error) {
	var a Availability
	if err := namesGet(ctx, strings.TrimRight(base, "/")+"/v1/available?"+url.Values{"name": {name}}.Encode(), &a); err != nil {
		return Availability{}, err
	}
	return a, nil
}

// DetectPublicIP asks HyperDrop's names service what source address reached
// it. A failure is an error of its own, never an empty answer the setup UI
// could mistake for "still detecting".
func DetectPublicIP(ctx context.Context, base string) (PublicIP, error) {
	var out PublicIP
	if err := namesGet(ctx, strings.TrimRight(base, "/")+"/v1/ip", &out); err != nil {
		return PublicIP{}, err
	}
	return out, nil
}

// namesGet GETs u from the names service and decodes a 200 answer into out;
// any other status becomes namesError.
func namesGet(ctx context.Context, u string, out any) error {
	req, err := http.NewRequestWithContext(ctx, "GET", u, nil)
	if err != nil {
		return err
	}
	resp, err := namesClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, err := ReadAll(resp.Body)
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return namesError(resp.StatusCode, data)
	}
	return Unmarshal(data, out)
}

// namesError turns a non-success names-service response into an error
// carrying its reported reason (available's shape) or error (claim's shape),
// falling back to the bare status when the body carries neither.
func namesError(status int, data []byte) error {
	var e struct {
		Error  string `json:"error"`
		Reason string `json:"reason"`
	}
	_ = Unmarshal(data, &e)
	switch {
	case e.Error != "":
		return fmt.Errorf("names service: %s", e.Error)
	case e.Reason != "":
		return fmt.Errorf("names service: %s", e.Reason)
	default:
		return fmt.Errorf("names service returned status %d", status)
	}
}
