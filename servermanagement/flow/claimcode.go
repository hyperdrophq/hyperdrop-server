package flow

import (
	"errors"
	"strings"
)

// ClaimAsking runs claim, asking ask for a fresh authenticator code of
// account whenever the claim answers that it needs one (totp-required, or
// totp-invalid for a refused code) and running it again with that code.
// *coded records that the account's claims need a code, so a later call,
// such as the retry once the owner approved, asks before it claims. A
// question answered with anything but a code ends the claim totp-cancelled.
func ClaimAsking(claim func(code string) (Claim, error), ask func(Question) Answer, account string, coded *bool) (Claim, error) {
	code, retry := "", false
	for {
		if *coded && code == "" {
			digits, ok := strings.CutPrefix(string(ask(Question{Kind: "totp", Retry: retry, Account: account, Purpose: PurposeClaim})), "code:")
			if !ok || strings.TrimSpace(digits) == "" {
				return Claim{}, &CodedError{Code: "totp-cancelled", Message: "claiming the free name was cancelled at the authenticator code"}
			}
			code = strings.TrimSpace(digits)
		}
		c, err := claim(code)
		if ce := (*CodedError)(nil); errors.As(err, &ce) && (ce.Code == "totp-required" || ce.Code == "totp-invalid") {
			*coded = true
			retry = code != ""
			code = ""
			continue
		}
		return c, err
	}
}
