package scenario

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"hyperdrop/server/internal/loadrig/report"
	"hyperdrop/server/internal/loadrig/target"
	"hyperdrop/server/internal/loadrig/volume"
	"hyperdrop/server/internal/shareid"
)

const (
	opPlaceRead    = "read a place"
	opPlaceSave    = "save a place"
	opPlaceSaveNew = "save a place in a new file"
	opPlacesFill   = "save 100 places of one share"
	opDeleteEmpty  = "delete a share with no places"
	opDeleteFull   = "delete a share with places"

	valPlacesHeld   = "places in the volume"
	valViewers      = "viewers"
	valDeletePlaces = "places of the deleted share"

	// placeViewers is how many people play at once, each saving every
	// placeEvery, over placeHold.
	placeViewers = 1000
	placeEvery   = 30 * time.Second
	placeHold    = 60 * time.Second
	placeWorkers = 64
	// placeShares is how many shares they play from.
	placeShares = 64
	// sharePlaces is how many places the deleted share holds.
	sharePlaces = 100_000
	// besideWorkers upload and list beside the viewers, one request each
	// every besideEvery.
	besideWorkers = 4
	besideEvery   = 100 * time.Millisecond
)

// The uploads and listings, alone first and then with the viewers playing.
func besideOps(when string) (upload, list string) { return "upload " + when, "list page " + when }

var positionsScenario = Scenario{
	Name: "positions",
	About: "Playing positions: 4 clients upload 1 KiB files and 4 read a listing page, one request each every " +
		"100 ms, for 60 s alone and then for 60 s beside 1,000 viewers. Each viewer is an account of its own " +
		"that reads its place once and saves every 30 s; every second one saves in a new file each time, so an " +
		"account that already holds its 500 loses its oldest. Then one share is given 100,000 places and " +
		"deleted, beside the delete of a share with none.",
	Run: positions,
}

func positions(ctx context.Context, e Env, rec *report.Recorder) error {
	var viewers []volume.Account
	for _, a := range e.Volume.Accounts {
		if a.Token != "" && len(viewers) < placeViewers {
			viewers = append(viewers, a)
		}
	}
	shares := visitorSample(e.Plan, placeShares)
	if len(viewers) == 0 || len(shares) == 0 {
		return Skip("the volume holds no account, or no share a viewer can open")
	}
	rec.Value(valPlacesHeld, float64(e.Plan.Places), "places")
	rec.Value(valViewers, float64(len(viewers)), "accounts")
	probe := e.probe()
	defer probe.Close()
	_, owner, err := quotaFree(ctx, e, probe)
	if err != nil {
		return err
	}
	hold := e.hold(placeHold)
	if err := beside(ctx, e, rec, probe, owner, "alone", time.Now().Add(hold)); err != nil {
		return err
	}
	end := time.Now().Add(hold)
	var wg sync.WaitGroup
	var besideErr error
	wg.Go(func() { besideErr = beside(ctx, e, rec, probe, owner, "beside viewers", end) })
	err = play(ctx, e, rec, viewers, shares, hold)
	wg.Wait()
	if err != nil {
		return err
	}
	if besideErr != nil {
		return besideErr
	}
	return deleteWatched(ctx, e, rec, owner, viewers)
}

// beside uploads and lists as owner until end.
func beside(ctx context.Context, e Env, rec *report.Recorder, probe *target.Client, owner, when string, end time.Time) error {
	upload, list := besideOps(when)
	id, err := createShare(ctx, probe, "probe", owner, map[string]any{"name": "positions " + when})
	if err != nil || id == "" {
		return createFailed("the share uploaded into", err)
	}
	var f atomic.Int64
	return parallel(ctx, e, rec, 2*besideWorkers, until(end), func(w int, c *target.Client) error {
		defer sleep(ctx, besideEvery)
		if w%2 == 1 {
			return firstPage(ctx, c, list, owner)
		}
		n := int(f.Add(1))
		_, err := putFile(ctx, c, upload, owner, id, fmt.Sprintf("p%06d.txt", n), n)
		return err
	})
}

func sleep(ctx context.Context, d time.Duration) {
	select {
	case <-ctx.Done():
	case <-time.After(d):
	}
}

// play runs the viewers for hold, each starting at its own moment of the
// first placeEvery. A worker owns every placeWorkers-th viewer and takes
// their requests in the order they fall due.
func play(ctx context.Context, e Env, rec *report.Recorder, viewers []volume.Account, shares []volume.ShareSpec, hold time.Duration) error {
	every := e.hold(placeEvery)
	start := time.Now()
	slugs := make([]string, len(viewers))
	due := make([]int, placeWorkers) // the worker's next request, counted over its viewers and their rounds
	workers := min(placeWorkers, len(viewers))
	return parallel(ctx, e, rec, workers, until(start.Add(hold)), func(w int, c *target.Client) error {
		mine := (len(viewers) - w + workers - 1) / workers
		k := due[w]
		due[w]++
		v, round := w+k%mine*workers, k/mine
		at := time.Duration(round)*every + every*time.Duration(v)/time.Duration(len(viewers))
		if at >= hold {
			sleep(ctx, time.Until(start.Add(hold)))
			return nil
		}
		sleep(ctx, time.Until(start.Add(at)))
		share, token := shares[v%len(shares)].ID, viewers[v].Token
		op := opPlaceSave
		if round == 0 {
			slugs[v] = shareid.NewSlug()
			if err := readPlace(ctx, c, token, share, slugs[v]); err != nil {
				return err
			}
		} else if v%2 == 1 {
			slugs[v] = shareid.NewSlug()
		}
		if v%2 == 1 {
			op = opPlaceSaveNew
		}
		_, err := savePlaces(ctx, c, op, token, share, []string{slugs[v]}, int64(at/time.Millisecond))
		return err
	})
}

func readPlace(ctx context.Context, c *target.Client, token, share, slug string) error {
	return c.Do(ctx, opPlaceRead, http.MethodGet, "/api/me/positions/"+share+"/"+slug+"?size=4&committedMs=5", token, nil,
		wantStatus(http.StatusOK))
}

// savePlaces saves one place in each of slugs and answers those the server
// was too busy to take.
func savePlaces(ctx context.Context, c *target.Client, op, token, share string, slugs []string, at int64) (busy []string, err error) {
	type place struct {
		Share       string `json:"share"`
		Slug        string `json:"slug"`
		Size        int64  `json:"size"`
		CommittedMS int64  `json:"committedMs"`
		AtMS        int64  `json:"atMs"`
		AgoMS       int64  `json:"agoMs"`
	}
	var in struct {
		Places []place `json:"places"`
	}
	for _, s := range slugs {
		in.Places = append(in.Places, place{Share: share, Slug: s, Size: 4, CommittedMS: 5, AtMS: at})
	}
	body, err := json.Marshal(in)
	if err != nil {
		return nil, err
	}
	err = c.Do(ctx, op, http.MethodPost, "/api/me/positions", token, bytes.NewReader(body), func(r *http.Response) error {
		var out struct {
			Places []struct{ Slug, Result string }
		}
		if err := decodeOK(r, &out); err != nil {
			return err
		}
		if len(out.Places) != len(slugs) {
			return fmt.Errorf("%d places answered, %d sent", len(out.Places), len(slugs))
		}
		for _, p := range out.Places {
			switch p.Result {
			case "kept":
			case "busy":
				busy = append(busy, p.Slug)
			default:
				return fmt.Errorf("a place answered %q", p.Result)
			}
		}
		return nil
	})
	return busy, err
}

// deleteWatched gives a share sharePlaces places, one full request from
// each of enough viewers, and times its delete beside that of a share
// nobody played.
func deleteWatched(ctx context.Context, e Env, rec *report.Recorder, owner string, viewers []volume.Account) error {
	c := e.client(rec, 0)
	defer c.Close()
	probe := e.probe()
	defer probe.Close()
	const perRequest = 100
	senders := min(e.times(sharePlaces/perRequest), len(viewers))
	for _, op := range []string{opDeleteEmpty, opDeleteFull} {
		id, err := createShare(ctx, probe, "probe", owner, map[string]any{"name": op})
		if err != nil || id == "" {
			return createFailed("the share deleted", err)
		}
		if op == opDeleteFull {
			for _, v := range viewers[:senders] {
				slugs := make([]string, perRequest)
				for i := range slugs {
					slugs[i] = shareid.NewSlug()
				}
				for len(slugs) > 0 {
					if slugs, err = savePlaces(ctx, c, opPlacesFill, v.Token, id, slugs, 60_000); err != nil {
						return err
					}
					if len(slugs) > 0 {
						sleep(ctx, time.Second)
					}
				}
			}
			rec.Value(valDeletePlaces, float64(senders*perRequest), "places")
			// The write-out leaves none of them in memory.
			sleep(ctx, visitFlushInterval+visitCountWait)
		}
		if err := c.Do(ctx, op, http.MethodDelete, "/api/shares/"+id, owner, nil, wantStatus(http.StatusNoContent)); err != nil {
			return err
		}
	}
	return ctx.Err()
}
