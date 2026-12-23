package apibase

import (
	"time"

	"hyperdrop/core/domainconn"
)

// DomainConnection is this server's side of a free name (domainconn).
type DomainConnection = domainconn.Connection

func (d DDNSInfo) facts() domainconn.Facts {
	return domainconn.Facts{Configured: d.Configured, Enrolling: d.Enrollment != nil,
		LastClaimError: d.LastClaimError, LastError: d.LastError, LastUpdate: d.LastUpdate}
}

// PublicationHeld reports whether a pending claim is past its approval and
// held back by the registry.
func (d DDNSInfo) PublicationHeld() bool { return d.facts().PublicationHeld() }

// Connection derives the state at now (domainconn.Derive).
func (d DDNSInfo) Connection(now time.Time) DomainConnection {
	return domainconn.Derive(d.facts(), now)
}
