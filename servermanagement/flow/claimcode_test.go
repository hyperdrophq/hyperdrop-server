package flow

import (
	"errors"
	"testing"
)

func TestClaimAskingAsksForACodeOnlyWhenTheClaimNeedsOne(t *testing.T) {
	var asked []Question
	ask := func(q Question) Answer { asked = append(asked, q); return "code:111111" }
	var codes []string
	claim := func(code string) (Claim, error) {
		codes = append(codes, code)
		if code == "" {
			return Claim{}, &CodedError{Code: "totp-required"}
		}
		return Claim{Configured: true}, nil
	}
	coded := false
	c, err := ClaimAsking(claim, ask, "admin", &coded)
	if err != nil || !c.Configured || !coded {
		t.Fatalf("claim = %+v, %v, coded %v", c, err, coded)
	}
	if len(codes) != 2 || codes[0] != "" || codes[1] != "111111" {
		t.Fatalf("codes = %q", codes)
	}
	if len(asked) != 1 || asked[0].Kind != "totp" || asked[0].Account != "admin" || asked[0].Purpose != PurposeClaim || asked[0].Retry {
		t.Fatalf("asked = %+v", asked)
	}
	// Once the account needs a code, the next claim asks before it runs.
	codes, asked = nil, nil
	if _, err := ClaimAsking(claim, ask, "admin", &coded); err != nil {
		t.Fatal(err)
	}
	if len(codes) != 1 || codes[0] != "111111" || len(asked) != 1 {
		t.Fatalf("second claim: codes %q, asked %+v", codes, asked)
	}
}

func TestClaimAskingAsksAgainForARefusedCode(t *testing.T) {
	var asked []Question
	answers := []Answer{"code:111111", "code:222222"}
	ask := func(q Question) Answer { asked = append(asked, q); a := answers[0]; answers = answers[1:]; return a }
	claim := func(code string) (Claim, error) {
		switch code {
		case "":
			return Claim{}, &CodedError{Code: "totp-required"}
		case "111111":
			return Claim{}, &CodedError{Code: "totp-invalid"}
		}
		return Claim{Configured: true}, nil
	}
	coded := false
	if c, err := ClaimAsking(claim, ask, "admin", &coded); err != nil || !c.Configured {
		t.Fatalf("claim = %+v, %v", c, err)
	}
	if len(asked) != 2 || asked[0].Retry || !asked[1].Retry {
		t.Fatalf("asked = %+v, want a retry on the second question", asked)
	}
}

func TestClaimAskingWithoutACodeNeverAsks(t *testing.T) {
	ask := func(Question) Answer { t.Fatal("asked for a code"); return "" }
	coded := false
	want := errors.New("names service down")
	if _, err := ClaimAsking(func(string) (Claim, error) { return Claim{}, want }, ask, "admin", &coded); !errors.Is(err, want) {
		t.Fatalf("err = %v", err)
	}
}

func TestClaimAskingEndsOnACancelledQuestion(t *testing.T) {
	coded := true
	_, err := ClaimAsking(func(string) (Claim, error) { t.Fatal("claimed"); return Claim{}, nil },
		func(Question) Answer { return "cancel" }, "admin", &coded)
	var ce *CodedError
	if !errors.As(err, &ce) || ce.Code != "totp-cancelled" {
		t.Fatalf("err = %v, want totp-cancelled", err)
	}
}
