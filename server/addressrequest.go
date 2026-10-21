package main

// An address change asked for on DSM (the upgrade wizard, the DSM page) is a
// one-line file the package writes while the server may be stopped,
// HYPERDROP_ADDRESS_REQUEST: "free <name>" or "domain <fqdn>". The server
// carries it out through its own domain switch, the one PUT /api/domain,
// PUT /api/ddns and DELETE /api/ddns make for the app, and only once the new
// address is proven: an own domain when it and its file origin resolve to
// the public address the names service sees, a free name when it is
// approved and published. Until then the old address keeps serving and the
// request waits, its reason in the status file and the health verdict, so a
// typo never moves links or the certificate to a name that does not
// resolve here.

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"os"
	"strings"
	"syscall"
	"time"

	"hyperdrop/server/internal/api"
	"hyperdrop/server/internal/ddns"
	"hyperdrop/server/internal/domain"
)

const (
	// addressRetry is how often a waiting request is checked again.
	addressRetry = 10 * time.Minute
	// addressRefresh is how often the status file's approval link is
	// re-read from the free-name state while a request waits; the names
	// service rotates the link every few minutes.
	addressRefresh = time.Minute
	// addressRequestLimit bounds the request file: one short line.
	addressRequestLimit = 512
	// addressApplyLimit bounds one attempt's calls to the resolver and the
	// names service.
	addressApplyLimit = 2 * time.Minute
)

const (
	addressInvalidText = "The requested address is not valid."
	addressRenameText  = "Change your free name in the HyperDrop app."
)

var errAddressInvalid = errors.New("the requested address is not valid")

// addressRequest is a parsed request: a free name (the bare name) or an own
// domain (lowercase, without a trailing dot).
type addressRequest struct {
	free bool
	name string
}

// readAddressRequest reads the request at path. The file must be a regular
// file of its own: a link, a directory or anything else is
// errAddressInvalid, and a link's target is never opened.
func readAddressRequest(path string) (addressRequest, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return addressRequest{}, err
	}
	if !fi.Mode().IsRegular() {
		return addressRequest{}, errAddressInvalid
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if errors.Is(err, syscall.ELOOP) {
		return addressRequest{}, errAddressInvalid
	}
	if err != nil {
		return addressRequest{}, err
	}
	defer f.Close()
	if fi, err := f.Stat(); err != nil {
		return addressRequest{}, err
	} else if !fi.Mode().IsRegular() {
		return addressRequest{}, errAddressInvalid
	}
	b, err := io.ReadAll(io.LimitReader(f, addressRequestLimit+1))
	if err != nil {
		return addressRequest{}, err
	}
	if len(b) > addressRequestLimit {
		return addressRequest{}, errAddressInvalid
	}
	return parseAddressRequest(string(b))
}

// parseAddressRequest accepts exactly one line, "free <name>" with a name
// the names service issues, or "domain <fqdn>" with a domain outside the
// free-name zone.
func parseAddressRequest(s string) (addressRequest, error) {
	line, rest, _ := strings.Cut(s, "\n")
	if strings.TrimSpace(rest) != "" {
		return addressRequest{}, errAddressInvalid
	}
	kind, value, ok := strings.Cut(strings.TrimSpace(line), " ")
	if !ok {
		return addressRequest{}, errAddressInvalid
	}
	switch kind {
	case "free":
		if ddns.ValidName(value) {
			return addressRequest{free: true, name: value}, nil
		}
	case "domain":
		d := strings.TrimSuffix(strings.ToLower(value), ".")
		if domain.Valid(d) && d != ddns.Zone && !strings.HasSuffix(d, "."+ddns.Zone) {
			return addressRequest{name: d}, nil
		}
	}
	return addressRequest{}, errAddressInvalid
}

// applyAddressRequest makes one attempt at the request at path. done is true
// when nothing is left to do: no request, the address switched, or the
// request refused (its file deleted and the reason in the status file's
// lastError). Otherwise the request stays, with its reason in the status
// file's addressPending, for the next attempt.
func applyAddressRequest(ctx context.Context, path string, dom *domain.Manager, up *ddns.Updater, st *statusWriter) (done bool, err error) {
	req, err := readAddressRequest(path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		st.Update(func(s *Status) { s.AddressPending = nil })
		return true, nil
	case errors.Is(err, errAddressInvalid):
		return refuseAddress(path, st, addressInvalidText)
	case err != nil:
		return false, err
	}
	ctx, cancel := context.WithTimeout(ctx, addressApplyLimit)
	defer cancel()
	if req.free {
		return applyFreeName(ctx, path, req.name, dom, up, st)
	}
	return applyDomain(ctx, path, req.name, dom, up, st)
}

// applyDomain moves to the own domain d once it is proven, in the order the
// app's switch takes: adopt the domain (cancelling a free name still
// waiting for approval, as PUT /api/domain does), then, once the domain has
// its certificate, release a free name this server holds (DELETE
// /api/ddns). A request for the current domain is done once no free name is
// held beside it.
func applyDomain(ctx context.Context, path, d string, dom *domain.Manager, up *ddns.Updater, st *statusWriter) (bool, error) {
	if dom.Current() != d {
		if reason := proveDomain(ctx, dom, up, d); reason != "" {
			return waitAddress(st, AddressPending{Address: d, Reason: reason}), nil
		}
		adopt := func() error { return dom.Adopt(d) }
		if err := up.ChangeDomain(ctx, adopt); err != nil {
			return waitAddress(st, AddressPending{Address: d, Reason: sentence(d+" could not be set up yet: ", err)}), err
		}
		log.Printf("address request: switched to %s", d)
	}
	held := up.Store().Snapshot()
	if held.Name == "" || held.Token == "" || held.Pending {
		return finishAddress(path, st)
	}
	if dom.CertStatus()[d].State != "issued" {
		return waitAddress(st, AddressPending{Address: d, Reason: d + " has no certificate yet."}), nil
	}
	if err := up.Release(ctx); err != nil {
		return waitAddress(st, AddressPending{Address: d, Reason: sentence(ddns.FQDN(held.Name)+" could not be disconnected yet: ", err)}), err
	}
	log.Printf("address request: disconnected %s", ddns.FQDN(held.Name))
	return finishAddress(path, st)
}

// proveDomain answers why d cannot be adopted yet, or "" once d and its file
// origin both resolve to this server's public IPv4: HYPERDROP_IP, else
// (behind NAT, where the server knows no public address of its own) the
// address the names service sees it come from.
func proveDomain(ctx context.Context, dom *domain.Manager, up *ddns.Updater, d string) string {
	ip := dom.IP
	if ip == "" {
		observed, ok := up.ObservedIPv4(ctx)
		if !ok {
			return "HyperDrop could not learn this NAS's public address yet."
		}
		ip = observed
	}
	for _, host := range []string{d, api.ShareHost(d)} {
		if !dom.PointsAt(ctx, host, ip) {
			return host + " does not point at this NAS yet."
		}
	}
	return ""
}

// applyFreeName moves to the free name through account approval, the path
// PUT /api/ddns takes: the current own domain keeps serving until the name
// is approved and published, when the updater adopts it. A different free
// name is changed in the app, never here.
func applyFreeName(ctx context.Context, path, name string, dom *domain.Manager, up *ddns.Updater, st *statusWriter) (bool, error) {
	fqdn := ddns.FQDN(name)
	current := dom.Current()
	if current == fqdn {
		return finishAddress(path, st)
	}
	if held := up.Store().Snapshot(); (held.Name != "" && held.Name != name) || strings.HasSuffix(current, "."+ddns.Zone) {
		return refuseAddress(path, st, addressRenameText)
	}
	serverID := ""
	if up.ServerID != nil {
		serverID = up.ServerID()
	}
	err := up.Choose(ctx, name, serverID)
	var serviceErr *ddns.ServiceError
	switch {
	case errors.As(err, &serviceErr) && serviceErr.Code == "account-required":
		return waitAddress(st, AddressPending{
			Address:     fqdn,
			Reason:      fqdn + " is waiting for approval in your HyperDrop account.",
			ApprovalURL: liveApprovalURL(up),
		}), nil
	case errors.Is(err, ddns.ErrNameTaken):
		return refuseAddress(path, st, fqdn+" is taken. Choose another name.")
	case errors.Is(err, ddns.ErrNameRefused):
		return refuseAddress(path, st, fqdn+" is not a name HyperDrop gives out. Choose another name.")
	case err != nil:
		return waitAddress(st, AddressPending{Address: fqdn, Reason: sentence(fqdn+" could not be claimed yet: ", err)}), err
	}
	if dom.Current() == fqdn {
		return finishAddress(path, st)
	}
	// A name this server already holds and publishes, beside an own domain,
	// is adopted as it is at boot.
	if held := up.Store().Snapshot(); held.Name == name && !held.Pending && held.LastUpdate != 0 && held.LastError == "" {
		if err := dom.Adopt(fqdn); err != nil {
			return waitAddress(st, AddressPending{Address: fqdn, Reason: sentence(fqdn+" could not be set up yet: ", err)}), err
		}
		log.Printf("address request: switched to %s", fqdn)
		return finishAddress(path, st)
	}
	return waitAddress(st, AddressPending{Address: fqdn, Reason: fqdn + " is not published yet."}), nil
}

// liveApprovalURL is the approval link of the free name waiting for
// approval, or "" when none is waiting or its link has expired.
func liveApprovalURL(up *ddns.Updater) string {
	s := up.Store().Snapshot()
	if !s.Pending || s.Enrollment == nil || s.Enrollment.ExpiresAt <= up.Now().Unix() {
		return ""
	}
	return s.Enrollment.ApprovalURL
}

// syncAddressApproval copies the live approval link into a waiting free-name
// request's status: the updater's own retries renew it between attempts.
func syncAddressApproval(up *ddns.Updater, st *statusWriter) {
	s := up.Store().Snapshot()
	if !s.Pending {
		return
	}
	link := liveApprovalURL(up)
	st.Update(func(status *Status) {
		p := status.AddressPending
		if p == nil || p.Address != ddns.FQDN(s.Name) || p.ApprovalURL == link {
			return
		}
		next := *p
		next.ApprovalURL = link
		status.AddressPending = &next
	})
}

// watchAddressRequest attempts the request at path until it is done or ctx
// ends: again every retry, and sooner when the waiting address has become
// the current one (the updater adopts an approved free name on its own).
// Every refresh it renews the status file's approval link.
func watchAddressRequest(ctx context.Context, path string, dom *domain.Manager, up *ddns.Updater, st *statusWriter, retry, refresh time.Duration) {
	for {
		done, err := applyAddressRequest(ctx, path, dom, up, st)
		if err != nil && ctx.Err() == nil {
			log.Printf("address request: %v", err)
		}
		if done || ctx.Err() != nil {
			return
		}
	wait:
		for next := time.Now().Add(retry); time.Now().Before(next); {
			select {
			case <-ctx.Done():
				return
			case <-time.After(refresh):
			}
			syncAddressApproval(up, st)
			if p := st.Current().AddressPending; p != nil && p.Address == dom.Current() {
				break wait
			}
		}
	}
}

// waitAddress records p as the request's reason for waiting, logging it
// when it changes, and answers false: not done.
func waitAddress(st *statusWriter, p AddressPending) bool {
	if cur := st.Current().AddressPending; cur == nil || cur.Address != p.Address || cur.Reason != p.Reason {
		log.Printf("address request: waiting to switch to %s: %s", p.Address, p.Reason)
	}
	st.Update(func(s *Status) { s.AddressPending = &p })
	return false
}

// finishAddress deletes the carried-out request and clears its status.
func finishAddress(path string, st *statusWriter) (bool, error) {
	st.Update(func(s *Status) { s.AddressPending = nil })
	if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return true, err
	}
	return true, nil
}

// refuseAddress deletes a request the server will not carry out and records
// why as the status file's lastError.
func refuseAddress(path string, st *statusWriter, reason string) (bool, error) {
	log.Printf("address request: refused: %s", reason)
	st.Update(func(s *Status) {
		s.AddressPending = nil
		s.LastError = reason
		s.At = time.Now().Unix()
	})
	if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return true, err
	}
	return true, nil
}

// sentence is prefix followed by err's text, ending in one full stop.
func sentence(prefix string, err error) string {
	return fmt.Sprintf("%s%s.", prefix, strings.TrimSuffix(err.Error(), "."))
}
