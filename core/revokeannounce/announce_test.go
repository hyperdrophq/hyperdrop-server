package revokeannounce

import (
	"testing"
	"time"

	"hyperdrop/core/catchannounce"
)

var usable = catchannounce.Activity{OnConsole: true, Idle: time.Minute}

func at(s string) time.Time { t, _ := time.Parse(time.RFC3339, s); return t }

func TestOneAnnouncementPerAdminAction(t *testing.T) {
	now := at("2026-09-23T12:00:00Z")
	two := 2
	revoked := []Source{
		{DropID: "d1", DropName: "Wedding", Source: "photo/2024", At: at("2026-09-23T11:00:00Z"), Files: &two},
		{DropID: "d2", DropName: "Trip", Source: "photo/2024", At: at("2026-09-23T11:00:00Z")},
		{DropID: "d3", DropName: "Old", Source: "video", At: at("2026-09-22T09:00:00Z")},
	}
	st, out := Evaluate(State{}, revoked, usable, now)
	if len(out) != 2 {
		t.Fatalf("announcements = %+v, want one per instant", out)
	}
	if out[0].At != at("2026-09-22T09:00:00Z") || out[1].Sources[0] != "photo/2024" || len(out[1].Drops) != 2 {
		t.Fatalf("order or grouping wrong: %+v", out)
	}
	if len(st.Announced) != 3 {
		t.Fatalf("state = %+v", st)
	}
	if _, again := Evaluate(st, revoked, usable, now); len(again) != 0 {
		t.Fatal("announced twice")
	}
}

func TestAFirstRunAnnouncesRecentRevokesOnly(t *testing.T) {
	now := at("2026-09-23T12:00:00Z")
	revoked := []Source{
		{DropID: "d1", DropName: "Old", Source: "photo", At: now.Add(-ReplayWindow - time.Hour)},
		{DropID: "d2", DropName: "New", Source: "photo", At: now.Add(-time.Hour)},
	}
	st, out := Evaluate(State{}, revoked, usable, now)
	if len(out) != 1 || out[0].Drops[0].ID != "d2" {
		t.Fatalf("announced %+v, want the recent one alone", out)
	}
	if len(st.Announced) != 2 {
		t.Fatal("the stale revoke must be remembered as announced, or it fires the day the window moves")
	}
}

func TestNothingSpeaksOnAMacNobodyIsAt(t *testing.T) {
	revoked := []Source{{DropID: "d1", Source: "photo", At: at("2026-09-23T11:00:00Z")}}
	st, out := Evaluate(State{}, revoked, catchannounce.Activity{}, at("2026-09-23T12:00:00Z"))
	if len(out) != 0 || len(st.Announced) != 0 {
		t.Fatalf("idle Mac spoke: %+v %+v", out, st)
	}
}

func TestARestoreForgetsTheKeySoALaterRevokeAnnouncesAgain(t *testing.T) {
	now := at("2026-09-23T12:00:00Z")
	first := []Source{{DropID: "d1", Source: "photo", At: at("2026-09-23T11:00:00Z")}}
	st, _ := Evaluate(State{}, first, usable, now)
	st, _ = Evaluate(st, nil, usable, now)
	if len(st.Announced) != 0 {
		t.Fatalf("restored key kept: %+v", st)
	}
	_, out := Evaluate(st, []Source{{DropID: "d1", Source: "photo", At: at("2026-09-23T11:30:00Z")}}, usable, now)
	if len(out) != 1 {
		t.Fatal("the second revoke was not announced")
	}
}
