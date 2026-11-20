package slack

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"sync"
	"time"

	"hyperdrop/server/internal/login"
)

// The pace of a sweep, which reads Tier 2 Web API methods for minutes on end.
const (
	// paceSpacing is the least time between the starts of two paced calls.
	paceSpacing = 3 * time.Second
	// maxRetryAfter is the longest rate limit a paced call waits out; a longer one ends it.
	maxRetryAfter = 120 * time.Second
	// triesPerCall is how many times a paced call is made before a rate limit ends it.
	triesPerCall = 3
	// sweepPageSize is the limit of each users.list page.
	sweepPageSize = 200
	// maxSweepPages bounds the pages a sweep reads of one tenant.
	maxSweepPages = 5000
)

// errTooManyPages ends a sweep of a tenant whose listing does not end within maxSweepPages.
var errTooManyPages = errors.New("slack: users.list does not end")

// pacer spaces the paced calls of one provider paceSpacing apart, whichever sweep or sync makes
// them.
type pacer struct {
	mu   sync.Mutex
	next time.Time
}

// wait holds a paced call until its turn: it reserves the earliest start at least paceSpacing
// after the last reserved one, and sleeps until then on clock, or until ctx ends.
func (p *pacer) wait(ctx context.Context, clock login.Clock) error {
	p.mu.Lock()
	now := clock.Now()
	at := p.next
	if at.Before(now) {
		at = now
	}
	p.next = at.Add(paceSpacing)
	p.mu.Unlock()
	return clock.Sleep(ctx, at.Sub(now))
}

// paced makes the Web API call in its turn of the pace and, when Slack limits the rate for at
// most maxRetryAfter, waits that long and makes it again, up to triesPerCall calls. It answers
// the last call's error: the *login.RateLimited that ended it, or ctx's error when ctx ended
// during a wait.
func (s *Slack) paced(ctx context.Context, method string, params url.Values, out any) (scopes, error) {
	for try := 1; ; try++ {
		if err := s.pace.wait(ctx, s.clock); err != nil {
			return scopes{}, fmt.Errorf("slack: %s: %w", method, err)
		}
		granted, err := s.api.callScoped(ctx, method, params, out)
		var limited *login.RateLimited
		if !errors.As(err, &limited) || try >= triesPerCall || limited.RetryAfter > maxRetryAfter {
			return granted, err
		}
		if err := s.clock.Sleep(ctx, limited.RetryAfter); err != nil {
			return scopes{}, fmt.Errorf("slack: %s: %w", method, err)
		}
	}
}

// Sweep reads every page of users.list for each of the provider's tenants (with team_id on an
// Enterprise organisation), paced, and classifies each person with the rule Check applies. The
// first page that cannot be read ends the sweep, and it then reports nobody: Slack failing or
// answering something unreadable, a rate limit paced does not wait out, ctx ending, or a listing
// past maxSweepPages. A bot token installed outside the provider's tenants (Home) reads no page
// and reports nobody.
func (s *Slack) Sweep(ctx context.Context) login.SweepResult {
	var r login.SweepResult
	if len(s.cfg.Tenants) == 0 {
		r.Incomplete = login.ErrNoTenants
		return r
	}
	if err := s.Home(ctx); err != nil {
		r.Incomplete = err
		return r
	}
	at := map[string]int{}
	for _, tenant := range s.cfg.Tenants {
		count, err := s.sweepTenant(ctx, tenant, &r.People, at)
		r.Tenants = append(r.Tenants, count)
		if err != nil {
			r.People, r.Incomplete = nil, err
			return r
		}
	}
	return r
}

// sweepTenant reads every page of tenant's listing into people, where at holds each person's
// index, and answers what it read.
func (s *Slack) sweepTenant(ctx context.Context, tenant string, people *[]login.Seen, at map[string]int) (login.TenantCount, error) {
	count := login.TenantCount{Tenant: tenant}
	cursor := ""
	for page := 1; page <= maxSweepPages; page++ {
		params := url.Values{"limit": {fmt.Sprint(sweepPageSize)}}
		if cursor != "" {
			params.Set("cursor", cursor)
		}
		if s.cfg.EnterpriseID != "" {
			params.Set("team_id", tenant)
		}
		var answer struct {
			Members *[]user `json:"members"`
			Meta    struct {
				NextCursor string `json:"next_cursor"`
			} `json:"response_metadata"`
		}
		if _, err := s.paced(ctx, "users.list", params, &answer); err != nil {
			return count, fmt.Errorf("slack: reading %s, page %d: %w", tenant, page, err)
		}
		if answer.Members == nil {
			return count, fmt.Errorf("slack: reading %s, page %d: users.list answered no members list", tenant, page)
		}
		for _, u := range *answer.Members {
			if u.ID == "" {
				return count, fmt.Errorf("slack: reading %s, page %d: users.list names a user without an id", tenant, page)
			}
		}
		count.Pages++
		for _, u := range *answer.Members {
			status, _ := s.classify(u)
			count.Listed++
			if status == login.StatusMember {
				count.Members++
			}
			merge(people, at, login.Seen{Subject: u.ID, Status: status})
		}
		if answer.Meta.NextCursor == "" {
			count.Complete = true
			return count, nil
		}
		cursor = answer.Meta.NextCursor
	}
	return count, fmt.Errorf("slack: reading %s: %w", tenant, errTooManyPages)
}

// merge adds seen to people, or settles the status of the person already there: a member stays a
// member and makes one of anyone else; a known status replaces an unknown one; otherwise the
// first status read stands.
func merge(people *[]login.Seen, at map[string]int, seen login.Seen) {
	i, ok := at[seen.Subject]
	if !ok {
		at[seen.Subject] = len(*people)
		*people = append(*people, seen)
		return
	}
	have := &(*people)[i]
	switch {
	case have.Status == login.StatusMember:
	case seen.Status == login.StatusMember, have.Status == login.StatusUnknown:
		have.Status = seen.Status
	}
}
