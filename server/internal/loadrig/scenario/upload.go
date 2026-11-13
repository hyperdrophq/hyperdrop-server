package scenario

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"sync/atomic"
	"time"

	"hyperdrop/server/internal/loadrig/report"
	"hyperdrop/server/internal/loadrig/target"
	"hyperdrop/server/internal/loadrig/volume"
)

const (
	opCreateShare = "create share"
	opPastCap     = "upload file past cap"
	opCreateOne   = "create one-file share"
	opUploadOne   = "upload one file"

	valUploadAccount  = "upload account index"
	valFilesUploaded  = "files uploaded"
	valFillTook       = "upload fill took"
	valShareFiles     = "upload share file count"
	valPastCap        = "file past the file cap"
	valGrowth         = "upload median, last window over first"
	valSharesCreated  = "shares created"
	valCreateRate     = "one-file shares per second"
	valCreateRefusals = "create refusals (429 or 503 busy)"
	valCreateAccounts = "accounts creating"
	valCreateBurst    = "create limit per account (burst)"
	valCreatePerHour  = "create limit per account per hour"

	// uploadAccount is the plan's account the fill uploads as, when it has
	// no quota.
	uploadAccount = 2
	// uploadLeast is the fewest files a fill short of the cap uploads.
	uploadLeast = 300
	// uploadWindow is how many files one row of the per-file cost covers.
	uploadWindow = 1000
	// uploadFileSize is each uploaded file's size.
	uploadFileSize = 1 << 10
	// createHold is how long the share creation runs, scaled.
	createHold = 20 * time.Second
	// createWorkers is how many clients create shares at once.
	createWorkers = 16
	// oneFileName is the file of every one-file share.
	oneFileName = "note.txt"
)

// uploadWindowOp is the op of the window holding file f, counting from 1.
func uploadWindowOp(f int) string {
	lo := (f-1)/uploadWindow*uploadWindow + 1
	return fmt.Sprintf("upload file %d-%d", lo, lo+uploadWindow-1)
}

var uploadScenario = Scenario{
	Name: "upload",
	About: "Uploading into a big share: one account without a quota creates a share and fills it through the " +
		"per-file upload route with 1 KiB files, one after another, to the file cap (at a scale below 1, to the " +
		"cap times the scale and at least 300 files), the per-file cost reported per 1,000 files so its growth " +
		"with the share's size is one table; at the cap, one file more. Then one-file shares created across " +
		"every account by 16 clients for 20 s, as fast as the create limit (100 at once, 600 an hour per account) " +
		"allows. The shares stay in the volume.",
	Run: upload,
}

func upload(ctx context.Context, e Env, rec *report.Recorder) error {
	if len(e.Volume.Accounts) == 0 {
		return Skip("the volume's manifest carries no accounts")
	}
	probe := e.probe()
	defer probe.Close()
	index, token, err := quotaFree(ctx, e, probe)
	if err != nil {
		return err
	}
	rec.Value(valUploadAccount, float64(index), "account")
	c := e.client(rec, 0)
	defer c.Close()

	id, err := createShare(ctx, c, opCreateShare, token, map[string]any{"name": "loadrig upload"})
	switch {
	case err != nil:
		return fmt.Errorf("creating the share to fill: %w", err)
	case id == "":
		return fmt.Errorf("the create limit refused the share to fill")
	}
	created := 1
	fill := e.Plan.FileCap
	if e.Scale > 0 && e.Scale < 1 {
		fill = min(e.Plan.FileCap, max(uploadLeast, int(float64(e.Plan.FileCap)*e.Scale)))
	}
	uploaded := 0
	began := time.Now()
	f := 0
	if err := repeat(ctx, e, count(fill), func() error {
		f++
		err := putFile(ctx, c, uploadWindowOp(f), token, id, fileRel(f), f)
		if err == nil {
			uploaded++
		}
		return err
	}); err != nil {
		return err
	}
	rec.Value(valFilesUploaded, float64(uploaded), "files")
	rec.Value(valFillTook, time.Since(began).Seconds(), "s")
	if fill == e.Plan.FileCap {
		status := 0
		over := e.Plan.FileCap + 1
		err := c.DoHeader(ctx, opPastCap, http.MethodPut, filePath(id, fileRel(over)), token, uploadHeader(id, over), bytes.NewReader(fileBytes(over)), func(r *http.Response) error {
			status = r.StatusCode
			return nil
		})
		if err != nil && !answering(e.Target) {
			return errStopped
		}
		if status == http.StatusCreated {
			uploaded++
		}
		rec.Value(valPastCap, float64(status), "status")
	} else {
		rec.NotAvailable(valPastCap, fmt.Sprintf("the fill stopped at %d files of the cap of %d at scale %g", fill, e.Plan.FileCap, e.Scale))
	}
	s, err := readShare(ctx, probe, "probe", id, token)
	if err != nil {
		return fmt.Errorf("reading the filled share %s: %w", id, err)
	}
	rec.Value(valShareFiles, float64(s.FileCount), "files")
	if s.FileCount != uploaded {
		rec.Wrong(valShareFiles, fmt.Sprintf("%d files were uploaded and committed, the share counts %d", uploaded, s.FileCount))
	}
	growth(rec)

	n, err := createAcross(ctx, e, rec)
	rec.Value(valSharesCreated, float64(created+n), "shares")
	return err
}

// quotaFree is the first account from uploadAccount on, then the ones
// before it, whose usage names no quota, with its token.
func quotaFree(ctx context.Context, e Env, probe *target.Client) (int, string, error) {
	tokens := map[string]string{}
	for _, a := range e.Volume.Accounts {
		tokens[a.Name] = a.Token
	}
	for k := range e.Plan.Accounts {
		i := (uploadAccount + k) % e.Plan.Accounts
		token := tokens[e.Plan.Account(i)]
		if token == "" {
			continue
		}
		var usage struct {
			QuotaBytes int64 `json:"quotaBytes"`
		}
		if err := probe.Do(ctx, "probe", http.MethodGet, "/api/me", token, nil, func(r *http.Response) error {
			return decodeOK(r, &usage)
		}); err != nil {
			return 0, "", fmt.Errorf("reading %s's usage: %w", e.Plan.Account(i), err)
		}
		if usage.QuotaBytes == 0 {
			return i, token, nil
		}
	}
	return 0, "", Skip("every account of the volume has a quota")
}

// createShare creates a share from body and answers its id, or "" when the
// create limit refused it.
func createShare(ctx context.Context, c *target.Client, op, token string, body map[string]any) (string, error) {
	b, err := json.Marshal(body)
	if err != nil {
		return "", err
	}
	var out struct {
		ID string `json:"id"`
	}
	err = c.Do(ctx, op, http.MethodPost, "/api/shares", token, bytes.NewReader(b), func(r *http.Response) error {
		if r.StatusCode == http.StatusTooManyRequests {
			return nil
		}
		if r.StatusCode != http.StatusCreated {
			return fmt.Errorf("answered %d", r.StatusCode)
		}
		if err := json.NewDecoder(r.Body).Decode(&out); err != nil {
			return fmt.Errorf("body: %w", err)
		}
		if out.ID == "" {
			return fmt.Errorf("a created share without an id")
		}
		return nil
	})
	return out.ID, err
}

// putFile uploads file f as rel into share id whole, in one ranged PUT,
// which commits it: the answer must be 201 naming rel at its size.
func putFile(ctx context.Context, c *target.Client, op, token, id, rel string, f int) error {
	return c.DoHeader(ctx, op, http.MethodPut, filePath(id, rel), token, uploadHeader(id, f), bytes.NewReader(fileBytes(f)), func(r *http.Response) error {
		if r.StatusCode != http.StatusCreated {
			return fmt.Errorf("answered %d", r.StatusCode)
		}
		var out struct {
			Path string `json:"path"`
			Size int64  `json:"size"`
		}
		if err := json.NewDecoder(r.Body).Decode(&out); err != nil {
			return fmt.Errorf("body: %w", err)
		}
		if out.Path != rel || out.Size != uploadFileSize {
			return fmt.Errorf("uploaded %s of %d bytes, committed %s of %d", rel, uploadFileSize, out.Path, out.Size)
		}
		return nil
	})
}

func filePath(id, rel string) string { return "/api/shares/" + id + "/files/" + rel }

// uploadHeader is the headers of file f's one ranged PUT: the whole file
// as one range, under a session of its own.
func uploadHeader(id string, f int) http.Header {
	return http.Header{
		"Upload-Session": {fmt.Sprintf("loadrig-%s-%06d", id, f)},
		"Upload-Total":   {strconv.Itoa(uploadFileSize)},
		"Upload-Range":   {"0-" + strconv.Itoa(uploadFileSize)},
	}
}

// fileRel is file f's relative path: a folder per window of files.
func fileRel(f int) string {
	return fmt.Sprintf("set%03d/file_%06d.txt", (f-1)/uploadWindow, f)
}

// fileBytes is file f's content: uploadFileSize bytes of text no other
// file shares.
func fileBytes(f int) []byte {
	b := make([]byte, uploadFileSize)
	for i := range b {
		b[i] = 'a' + byte((f+i)%26)
	}
	copy(b, fmt.Sprintf("loadrig file %d\n", f))
	b[len(b)-1] = '\n'
	return b
}

// growth reports the per-file median of the last window over the first's,
// once the fill has more than one window.
func growth(rec *report.Recorder) {
	var first, last report.Op
	windows := 0
	for _, o := range rec.Scenario("", 0).Ops {
		if o.Name == uploadWindowOp(1+windows*uploadWindow) && o.ByAnswer["201"] > 0 {
			if windows == 0 {
				first = o
			}
			last = o
			windows++
		}
	}
	if windows < 2 || first.P50 <= 0 {
		rec.NotAvailable(valGrowth, "the fill holds one window of files")
		return
	}
	rec.Value(valGrowth, float64(last.P50)/float64(first.P50), "x")
}

// createAcross creates one-file shares across every account of the volume
// for the scaled createHold, each worker moving to another account every
// round, and answers how many it created. A share the create limit refuses
// is an answer; one created is uploaded its file.
func createAcross(ctx context.Context, e Env, rec *report.Recorder) (int, error) {
	var accts []volume.Account
	for _, a := range e.Volume.Accounts {
		if a.Token != "" {
			accts = append(accts, a)
		}
	}
	workers := min(createWorkers, len(accts))
	rec.Value(valCreateAccounts, float64(len(accts)), "accounts")
	rec.Value(valCreateBurst, createBurst, "shares")
	rec.Value(valCreatePerHour, createPerHour, "shares")
	manifest := map[string]any{"name": "loadrig one file", "files": []map[string]any{{"path": oneFileName, "size": uploadFileSize}}}
	var created atomic.Int64
	rounds := make([]int, workers)
	began := time.Now()
	err := parallel(ctx, e, rec, workers, until(began.Add(e.hold(createHold))), func(w int, c *target.Client) error {
		a := accts[(w+rounds[w]*workers)%len(accts)]
		rounds[w]++
		id, err := createShare(ctx, c, opCreateOne, a.Token, manifest)
		if err != nil || id == "" {
			return err
		}
		created.Add(1)
		return putFile(ctx, c, opUploadOne, a.Token, id, oneFileName, 0)
	})
	wall := time.Since(began)
	n := int(created.Load())
	rec.Value(valCreateRate, float64(n)/wall.Seconds(), "shares/s")
	refused := 0
	for _, o := range rec.Scenario("", 0).Ops {
		if o.Name == opCreateOne {
			refused = refusals(o)
		}
	}
	rec.Value(valCreateRefusals, float64(refused), "answers")
	return n, err
}
