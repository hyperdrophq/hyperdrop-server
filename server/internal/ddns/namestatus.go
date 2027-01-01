package ddns

// NameStatus is how far a free name is from serving this server.
type NameStatus string

const (
	// NameServes: the name resolves here, or the domain is no free name.
	NameServes NameStatus = ""
	// NameAsking: the names service has given no usable answer yet, so there
	// is no approval link.
	NameAsking NameStatus = "asking"
	// NameNeedsApproval: an approval link is live and nobody has used it.
	NameNeedsApproval NameStatus = "needs-approval"
	// NameUnreachable: the account approved the name, and the names service
	// could not reach this server on port 80 to finish the claim.
	NameUnreachable NameStatus = "unreachable"
	// NameWaiting: the account approved the name, and the names service puts
	// its publication off (a certificate quota, a busy DNS provider).
	NameWaiting NameStatus = "waiting"
	// NameConnecting: the claim is granted and its first publication is left.
	NameConnecting NameStatus = "connecting"
	// NameNotHeld: this server holds no such name. It was refused,
	// disconnected or released, and may belong to someone else.
	NameNotHeld NameStatus = "not-held"
)

// NameStatus is the status of domain, the address this server is configured
// to serve. It never takes tickMu: a claim holds that lock for as long as the
// names service takes to answer, and pages ask meanwhile.
func (u *Updater) NameStatus(domain string) NameStatus {
	if !InFreeZone(domain) {
		return NameServes
	}
	st := u.store.Snapshot()
	if st.Name == "" || FQDN(st.Name) != domain {
		// The name being served is parked in the forwards file, still
		// connected, while another one is claimed in its place.
		if u.Forwards != nil {
			if e, ok := u.Forwards.Get(domain); ok && u.parkedServes(e) {
				return NameServes
			}
		}
		// A parked name returns to the slot before it leaves the file, so a
		// miss in both is real only when the slot is read again after it.
		if st = u.store.Snapshot(); st.Name == "" || FQDN(st.Name) != domain {
			return NameNotHeld
		}
	}
	switch {
	case st.Cancelled || st.tokenRefused():
		return NameNotHeld
	case !st.Pending, st.LastUpdate != 0:
		// A published claim already resolves, whatever its confirmation
		// still waits for.
		return NameServes
	case st.Approved:
		return NameConnecting
	}
	// A claim beside the name's parked token: the name was connected here,
	// and the names service has not said that it is no longer.
	if u.Forwards != nil {
		if e, ok := u.Forwards.Get(domain); ok && u.parkedServes(e) {
			return NameServes
		}
	}
	if approved, _ := u.claimAnswer.Load().(NameStatus); approved != "" {
		return approved
	}
	if st.Enrollment != nil && st.Enrollment.ExpiresAt > u.Now().Unix() {
		return NameNeedsApproval
	}
	return NameAsking
}

// noteClaim keeps what a claim's refusal says about its approval. The codes
// of the last two cases are answered only to a claim the account has
// approved. An answer that says nothing about it, such as a timeout, leaves
// the last one.
func (u *Updater) noteClaim(code string) {
	switch code {
	case "", "account-required":
		u.claimAnswer.Store(NameStatus(""))
	case "unreachable":
		u.claimAnswer.Store(NameUnreachable)
	case "reachability-busy", "certificates", "account-publication-limit", "dns-busy", "dns-failed", "dns-publishing":
		u.claimAnswer.Store(NameWaiting)
	}
}
