package main

import (
	"errors"
	"fmt"
	"io/fs"
	"os"

	"hyperdrop/server/internal/api"
	"hyperdrop/server/internal/auditlog"
	"hyperdrop/server/internal/metadb"
)

// operatorAudit records action, about target with detail d, as the
// operator's by the command line in the audit log of the volume in dataDir,
// whose database db is open: only while the log's stored switch is on and
// its file exists. It never creates the file, so a volume whose server has
// not opened its log yet gains none. A switch it cannot read or a file it
// cannot write is printed and changes nothing the command did. The running
// server's count of entries takes this one in at its next recount.
func operatorAudit(dataDir string, db *metadb.DB, action, target string, d auditlog.Detail) {
	on, err := api.AuditLogOn(db)
	if err != nil {
		fmt.Fprintf(os.Stderr, "audit log: reading its switch: %v\n", err)
		return
	}
	if !on {
		return
	}
	s, err := auditlog.OpenExisting(dataDir)
	if errors.Is(err, fs.ErrNotExist) {
		return
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "audit log: %v\n", err)
		return
	}
	defer s.Close()
	e := auditlog.Entry{ActorKind: auditlog.KindOperator, Via: auditlog.ViaCLI, Action: action, Target: target, Detail: d}
	if err := s.Append([]auditlog.Entry{e}); err != nil {
		fmt.Fprintf(os.Stderr, "audit log: recording %s: %v\n", action, err)
	}
}
