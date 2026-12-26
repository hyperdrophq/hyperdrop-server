package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"strconv"
	"sync"
	"time"

	"hyperdrop/server/internal/auditlog"
	"hyperdrop/server/internal/metadb"
)

// auditLogKey is the server setting behind the audit log's switch: the
// UnixNano of the moment it was turned on, absent while it is off. The
// previous release ignores it, as it ignores every setting it does not name.
const auditLogKey = "audit_log"

// auditRetentionKey is the audit log's retention in effect, in days, absent
// for auditlog.RetentionDefault.
const auditRetentionKey = "audit_retention_days"

// auditRetentionPendingKey is a lowered retention waiting to take effect, an
// auditRetentionPending's JSON, absent while none waits. auditRetentionKey
// keeps the retention in effect until the wait ends, so the previous
// release, which reads only that key, never erases by the lower value.
const auditRetentionPendingKey = "audit_retention_pending"

// auditRetentionPending is a lowered retention waiting auditlog.RetentionDelay
// before it takes effect.
type auditRetentionPending struct {
	// Days is the retention chosen.
	Days int `json:"days"`
	// From is the retention in effect when it was chosen: a pending row whose
	// From is no longer the one in effect was overtaken by a change written
	// beside it and is dropped.
	From int `json:"from"`
	// EraseFrom is when it takes effect, to the second.
	EraseFrom time.Time `json:"eraseFrom"`
	// By is the username of the administrator who chose it.
	By string `json:"by"`
}

// auditRetentionMu serializes the reads that apply a pending retention with
// the changes that write one, so neither loses the other's write.
var auditRetentionMu sync.Mutex

// auditSwitchWait bounds how long a request waits for the audit log's switch
// to move: turning the log on or off writes its file, and a stalled disk
// must not hold the request. A variable so a test can shorten it.
var auditSwitchWait = 10 * time.Second

var (
	// errAuditBusy is a move of the switch that started and did not finish
	// within auditSwitchWait; it goes on and completes when the file answers.
	errAuditBusy = errors.New("the audit log's file did not answer in time; the change goes on and is made once it does")
	// errAuditSwitchWaiting is a move that never started: another move of
	// the switch held it for all of auditSwitchWait.
	errAuditSwitchWaiting = errors.New("another change of the audit log is still being made; nothing was changed, try again in a moment")
	// errAuditUnavailable is a switch the file refused to move.
	errAuditUnavailable = errors.New("the audit log's file cannot be written")
)

// AuditLogOn reports whether the audit log's switch is on in db: a stored
// value other than "off".
func AuditLogOn(db *metadb.DB) (bool, error) {
	v, ok, err := db.Setting(auditLogKey)
	if err != nil {
		return false, err
	}
	return ok && v != "off", nil
}

// SetAuditLogSwitch stores the audit log's switch: on records now's moment,
// keeping the moment of a switch already on; off deletes the setting.
func SetAuditLogSwitch(db *metadb.DB, on bool, now time.Time) error {
	if !on {
		return db.DeleteSetting(auditLogKey)
	}
	if already, err := AuditLogOn(db); err != nil || already {
		return err
	}
	return db.SetSetting(auditLogKey, strconv.FormatInt(now.UnixNano(), 10))
}

// AuditRetentionAt answers the audit log's retention in effect at now, in
// days, the prune's retention: a lowered one only once its EraseFrom has
// come, when it is applied (auditRetentionAt). It answers the error of a
// settings read that failed, and no retention.
func AuditRetentionAt(db *metadb.DB, now time.Time) (int, error) {
	d, _, err := auditRetentionAt(db, now)
	return d, err
}

// auditRetentionAt answers the retention in effect at now and the lowered one
// still waiting, nil when none waits. A pending retention whose EraseFrom has
// come is applied: written as the retention in effect and its row deleted in
// one transaction; until that write succeeds the retention in effect stays
// the one it lowers. A pending row that cannot be decoded, or whose From is
// no longer the retention in effect, is deleted. A settings read that fails
// answers its error and neither retention.
func auditRetentionAt(db *metadb.DB, now time.Time) (int, *auditRetentionPending, error) {
	auditRetentionMu.Lock()
	defer auditRetentionMu.Unlock()
	return auditRetentionLocked(db, now)
}

func auditRetentionLocked(db *metadb.DB, now time.Time) (int, *auditRetentionPending, error) {
	inEffect, err := storedAuditRetention(db)
	if err != nil {
		return 0, nil, err
	}
	raw, ok, err := db.Setting(auditRetentionPendingKey)
	if err != nil {
		return 0, nil, err
	}
	if !ok {
		return inEffect, nil, nil
	}
	var p auditRetentionPending
	if json.Unmarshal([]byte(raw), &p) != nil || !validAuditRetention(p.Days) || p.Days >= inEffect || p.From != inEffect || p.EraseFrom.IsZero() {
		if err := db.DeleteSetting(auditRetentionPendingKey); err != nil {
			log.Printf("audit log: dropping a pending retention: %v", err)
		}
		return inEffect, nil, nil
	}
	if now.Before(p.EraseFrom) {
		return inEffect, &p, nil
	}
	if err := db.ReplaceSettings(map[string]string{auditRetentionKey: strconv.Itoa(p.Days)}, auditRetentionPendingKey); err != nil {
		log.Printf("audit log: applying the pending retention: %v", err)
		return inEffect, &p, nil
	}
	return p.Days, nil, nil
}

// storedAuditRetention answers the retention stored in effect:
// auditlog.RetentionDefault when none is stored or the stored value is not a
// number, a stored value outside RetentionMin to RetentionMax brought inside
// it, and the error of a read that failed.
func storedAuditRetention(db *metadb.DB) (int, error) {
	v, ok, err := db.Setting(auditRetentionKey)
	if err != nil {
		return 0, err
	}
	if !ok {
		return auditlog.RetentionDefault, nil
	}
	d, err := strconv.Atoi(v)
	if err != nil {
		return auditlog.RetentionDefault, nil
	}
	return min(max(d, auditlog.RetentionMin), auditlog.RetentionMax), nil
}

// validAuditRetention reports whether days is a retention an administrator
// may set.
func validAuditRetention(days int) bool {
	return days >= auditlog.RetentionMin && days <= auditlog.RetentionMax
}

// auditSettings fills the settings document's audit log fields: the switch
// and the state while the log is on, and the retention, entry count and size
// while it is on or has a file. A server that never turned it on answers
// none of them. It never opens the file: the count is the one the log's
// writer keeps (auditlog.Log.Stats; absent until the writer has opened the
// file, within its first second for a file that exists while the log is
// off), and the size is read from the directory, so an administrator's
// status read never waits on the audit file. A retention that cannot be
// read answers its error, which the document's caller answers in place of
// the document.
func (h *handler) auditSettings(out *serverSettingsOut) error {
	on := h.auditLog.On()
	entries, bytes, exists := h.auditLog.Stats()
	if !on && !exists {
		return nil
	}
	out.AuditLog = on
	out.AuditState = h.auditLog.State()
	if h.push != nil {
		out.AuditState = h.push.auditStateNow()
	}
	inEffect, pending, err := auditRetentionAt(h.db, time.Now())
	if err != nil {
		return err
	}
	out.AuditRetentionDays = inEffect
	if pending != nil {
		out.AuditRetentionDays = pending.Days
		out.AuditRetentionEraseFrom = wireTime(pending.EraseFrom)
		out.AuditRetentionChangedBy = pending.By
		out.AuditRetentionInEffectDays = inEffect
	}
	out.AuditEntries, out.AuditBytes = entries, bytes
	return nil
}

// auditRetentionRefused answers why a retention cannot be stored now, ""
// when it can: while the log is off and has no file, there is nothing it
// would keep, and storing it would create nothing either.
func (h *handler) auditRetentionRefused(turningOn bool) string {
	if turningOn || h.auditLog.On() {
		return ""
	}
	if _, _, exists := h.auditLog.Stats(); exists {
		return ""
	}
	return "the audit log is off and holds no entries"
}

// setAuditRetention stores days, chosen by the request r's account, as the
// audit log's retention (setAuditRetentionAt) and records the change, with
// when it takes effect for a lowered one.
func (h *handler) setAuditRetention(r *http.Request, days int) error {
	pending, changed, err := setAuditRetentionAt(h.db, days, reqUser(r).Username, time.Now())
	if err != nil || !changed {
		return err
	}
	d := auditlog.Retention{Days: days}
	if pending != nil {
		at := pending.EraseFrom
		d.EraseFrom = &at
	}
	h.audit(r, auditlog.ActAuditRetention, auditWhat{Detail: d})
	return nil
}

// setAuditRetentionAt stores days, chosen by by at now, as the audit log's
// retention, and answers the lowering it left waiting (nil when none) and
// whether the retention chosen changed. Days at or above the retention in
// effect takes effect at once and drops any pending lowering; days below it
// waits auditlog.RetentionDelay, replacing a pending lowering and restarting
// the wait, and the retention already pending changes nothing.
func setAuditRetentionAt(db *metadb.DB, days int, by string, now time.Time) (*auditRetentionPending, bool, error) {
	auditRetentionMu.Lock()
	defer auditRetentionMu.Unlock()
	inEffect, pending, err := auditRetentionLocked(db, now)
	if err != nil {
		return nil, false, err
	}
	if pending != nil && pending.Days == days {
		return pending, false, nil
	}
	chosen := inEffect
	if pending != nil {
		chosen = pending.Days
	}
	if days >= inEffect {
		err := db.ReplaceSettings(map[string]string{auditRetentionKey: strconv.Itoa(days)}, auditRetentionPendingKey)
		return nil, err == nil && days != chosen, err
	}
	p := auditRetentionPending{Days: days, From: inEffect, EraseFrom: now.Add(auditlog.RetentionDelay).UTC().Truncate(time.Second), By: by}
	raw, err := json.Marshal(p)
	if err != nil {
		return nil, false, err
	}
	if err := db.SetSetting(auditRetentionPendingKey, string(raw)); err != nil {
		return nil, false, err
	}
	return &p, true, nil
}

// pendingAuditRetention answers the lowered retention waiting to take effect
// now, nil when none waits, or the error reading it (auditRetentionAt).
func (h *handler) pendingAuditRetention() (*auditRetentionPending, error) {
	_, p, err := auditRetentionAt(h.db, time.Now())
	return p, err
}

// setAuditLog turns the audit log on or off for the request r, whose account
// the audit-on or audit-off entry names. The move runs on its own goroutine
// under h.auditSwitch, which also serializes it with the reread of the
// stored switch; the request waits for it at most auditSwitchWait or until
// its context ends, then answers errAuditBusy while the move goes on, or
// errAuditSwitchWaiting when another move held the switch all that time and
// this one never started.
func (h *handler) setAuditLog(r *http.Request, on bool) error {
	action := auditlog.ActAuditOff
	if on {
		action = auditlog.ActAuditOn
	}
	e := h.auditEntry(r, action, auditWhat{})
	ctx, cancel := context.WithTimeout(r.Context(), auditSwitchWait)
	defer cancel()
	select {
	case h.auditSwitch <- struct{}{}:
	case <-ctx.Done():
		return errAuditSwitchWaiting
	}
	done := make(chan error, 1)
	go func() {
		defer func() { <-h.auditSwitch }()
		done <- h.moveAuditLog(on, e)
	}()
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		return errAuditBusy
	}
}

// moveAuditLog turns the log and the stored switch to on, e being the
// audit-on or audit-off entry; the caller holds h.auditSwitch. The stored
// switch moves first in both directions, so a server stopped before the log
// writes e starts in the state asked for (auditlog.Log.Start then writes the
// entry, as the operator's). On: the switch is stored, then the log writes e
// as its first entry; a file that refuses it takes the switch back off. Off:
// the switch is deleted, then the log writes what it holds and e as its last
// entry, the visits counted past the cap written before it (and a visit
// between that and the end written as its own entry); a failed final write
// leaves the log off all the same (auditlog.Log.TurnOff), and the transfers
// and visits it remembered are forgotten.
func (h *handler) moveAuditLog(on bool, e auditlog.Entry) error {
	if on {
		if err := SetAuditLogSwitch(h.db, true, time.Now()); err != nil {
			return err
		}
		if err := h.auditLog.TurnOn(e); err != nil {
			if derr := h.db.DeleteSetting(auditLogKey); derr != nil {
				log.Printf("audit log: turning on failed and the switch stays stored: %v", derr)
			}
			return fmt.Errorf("%w: %v", errAuditUnavailable, err)
		}
		return nil
	}
	if err := SetAuditLogSwitch(h.db, false, time.Now()); err != nil {
		return err
	}
	h.drainVisitCap()
	if err := h.auditLog.TurnOff(e); err != nil {
		log.Printf("audit log: turned off; its last entries were not written: %v", err)
	}
	h.auditTransfers.clear()
	h.auditOnce.clear()
	h.auditVisitors.clear()
	h.auditVisitCap.clear()
	return nil
}

// writeAuditRefusal answers a switch that did not move.
func writeAuditRefusal(w http.ResponseWriter, err error) {
	if errors.Is(err, errAuditBusy) || errors.Is(err, errAuditSwitchWaiting) || errors.Is(err, errAuditUnavailable) {
		writeErrorCode(w, http.StatusServiceUnavailable, "audit-log-unavailable", err.Error())
		return
	}
	writeRefusal(w, err)
}

// RereadAuditLog turns the audit log to match its stored switch, for a switch
// the operator's audit-log command turned on the volume: boot calls it every
// auditlog.Heartbeat and on SIGUSR1. The audit-on or audit-off entry it
// writes names the operator. A switch still moving, or one that cannot be
// read, is left for the next reread.
func (s *Server) RereadAuditLog() { s.h.rereadAuditLog() }

func (h *handler) rereadAuditLog() {
	select {
	case h.auditSwitch <- struct{}{}:
	default:
		return
	}
	defer func() { <-h.auditSwitch }()
	on, err := AuditLogOn(h.db)
	if err == nil {
		switch {
		case on && !h.auditLog.On():
			err = h.auditLog.TurnOn(h.auditEntryBy(auditlog.KindOperator, auditlog.ActAuditOn, auditWhat{}))
		case !on && h.auditLog.On():
			h.drainVisitCap()
			err = h.auditLog.TurnOff(h.auditEntryBy(auditlog.KindOperator, auditlog.ActAuditOff, auditWhat{}))
			h.auditTransfers.clear()
			h.auditOnce.clear()
			h.auditVisitors.clear()
			h.auditVisitCap.clear()
		}
	}
	if err != nil {
		if !h.auditRereadFailed.Swap(true) {
			log.Printf("audit log: following the stored switch: %v", err)
		}
		return
	}
	h.auditRereadFailed.Store(false)
}
