package api

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"strconv"
	"time"

	"hyperdrop/server/internal/auditlog"
	"hyperdrop/server/internal/metadb"
)

// auditLogKey is the server setting behind the audit log's switch: the
// UnixNano of the moment it was turned on, absent while it is off. The
// previous release ignores it, as it ignores every setting it does not name.
const auditLogKey = "audit_log"

// auditRetentionKey is the audit log's retention in days, absent for
// auditlog.RetentionDefault.
const auditRetentionKey = "audit_retention_days"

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

// AuditRetentionDays answers the audit log's retention in days:
// auditlog.RetentionDefault when none is stored or it cannot be read, and a
// stored value outside RetentionMin to RetentionMax brought inside it.
func AuditRetentionDays(db *metadb.DB) int {
	v, ok, err := db.Setting(auditRetentionKey)
	if err != nil || !ok {
		return auditlog.RetentionDefault
	}
	d, err := strconv.Atoi(v)
	if err != nil {
		return auditlog.RetentionDefault
	}
	return min(max(d, auditlog.RetentionMin), auditlog.RetentionMax)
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
// status read never waits on the audit file.
func (h *handler) auditSettings(out *serverSettingsOut) {
	on := h.auditLog.On()
	entries, bytes, exists := h.auditLog.Stats()
	if !on && !exists {
		return
	}
	out.AuditLog = on
	out.AuditState = h.auditLog.State()
	if h.push != nil {
		out.AuditState = h.push.auditStateNow()
	}
	out.AuditRetentionDays = AuditRetentionDays(h.db)
	out.AuditEntries, out.AuditBytes = entries, bytes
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

// setAuditRetention stores days as the audit log's retention and records the
// change.
func (h *handler) setAuditRetention(r *http.Request, days int) error {
	old := AuditRetentionDays(h.db)
	if err := h.db.SetSetting(auditRetentionKey, strconv.Itoa(days)); err != nil {
		return err
	}
	if days != old {
		h.audit(r, auditlog.ActAuditRetention, auditWhat{Detail: auditlog.Retention{Days: days}})
	}
	return nil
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
// entry; a failed final write leaves the log off all the same
// (auditlog.Log.TurnOff), and the transfers it remembered are forgotten.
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
	if err := h.auditLog.TurnOff(e); err != nil {
		log.Printf("audit log: turned off; its last entries were not written: %v", err)
	}
	h.auditTransfers.clear()
	h.auditOnce.clear()
	h.auditVisitors.clear()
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
			err = h.auditLog.TurnOff(h.auditEntryBy(auditlog.KindOperator, auditlog.ActAuditOff, auditWhat{}))
			h.auditTransfers.clear()
			h.auditOnce.clear()
			h.auditVisitors.clear()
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
