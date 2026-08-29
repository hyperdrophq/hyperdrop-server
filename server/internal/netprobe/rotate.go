package netprobe

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strings"
)

// Probe is one resolver that answers "what address did this query come
// from". All three are IN-class, which is why net.Resolver covers them and
// no DNS library is needed: Cloudflare's whoami.cloudflare is deliberately
// absent, answering only to a CHAOS-class query the standard library cannot
// express.
type Probe struct {
	Name     string
	Resolver string // host:port the query is sent to
	Query    string // the name looked up
	TXT      bool   // this one answers as TXT rather than A
}

var Probes = []Probe{
	{Name: "opendns", Resolver: "resolver1.opendns.com:53", Query: "myip.opendns.com"},
	{Name: "akamai", Resolver: "ns1-1.akamaitech.net:53", Query: "whoami.akamai.net"},
	{Name: "google", Resolver: "ns1.google.com:53", Query: "o-o.myaddr.l.google.com", TXT: true},
}

// Backoff doubles per consecutive failure, to this many ticks. At a one
// minute tick that is a little over two hours between attempts on a provider
// that is simply gone.
const maxSkip = 128

// Rotator asks one provider per tick, in turn, so no operator's free service
// carries more than its share of the fleet. A provider that fails is skipped
// to the next one immediately rather than costing the whole tick, and one
// that keeps failing is asked exponentially less often.
//
// Its fields are mutated with no lock of their own: safe only because the
// sole callers, ddns.Updater.Tick and ddns.Updater.Adopt, both hold that
// updater's tickMu for the whole call, including the Address call this drives,
// so at most one goroutine ever touches a Rotator at a time.
type Rotator struct {
	next   int
	fails  map[string]int
	skip   map[string]int
	lookup func(context.Context, Probe) (string, error)
}

func NewRotator() *Rotator {
	r := &Rotator{fails: map[string]int{}, skip: map[string]int{}}
	r.lookup = query
	return r
}

// SetLookupForTest replaces the DNS query with a stub. Production code never
// calls it.
func (r *Rotator) SetLookupForTest(f func(context.Context, Probe) (string, error)) {
	r.lookup = f
}

// Address returns this network's public IPv4 and whether any provider
// answered. False means every provider failed in this tick, which upstream
// treats as no news: the previously known address stands.
func (r *Rotator) Address(ctx context.Context) (string, bool) {
	for i := 0; i < len(Probes); i++ {
		p := Probes[(r.next+i)%len(Probes)]
		if r.skip[p.Name] > 0 {
			r.skip[p.Name]--
			continue
		}
		addr, err := r.lookup(ctx, p)
		if err != nil || addr == "" {
			r.fails[p.Name]++
			r.skip[p.Name] = backoff(r.fails[p.Name])
			continue
		}
		r.fails[p.Name] = 0
		r.skip[p.Name] = 0
		r.next = (r.next + i + 1) % len(Probes)
		return addr, true
	}
	r.next = (r.next + 1) % len(Probes)
	return "", false
}

func backoff(fails int) int {
	skip := 1
	for i := 1; i < fails && skip < maxSkip; i++ {
		skip *= 2
	}
	if skip > maxSkip {
		skip = maxSkip
	}
	return skip
}

func query(ctx context.Context, p Probe) (string, error) {
	r := &net.Resolver{PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, p.Resolver)
		}}
	if p.TXT {
		txts, err := r.LookupTXT(ctx, p.Query)
		if err != nil {
			return "", err
		}
		for _, t := range txts {
			if ip := publicV4(strings.Trim(t, `"`)); ip != "" {
				return ip, nil
			}
		}
		return "", fmt.Errorf("%s: no address in the TXT answer", p.Name)
	}
	addrs, err := r.LookupHost(ctx, p.Query)
	if err != nil {
		return "", err
	}
	for _, a := range addrs {
		if ip := publicV4(a); ip != "" {
			return ip, nil
		}
	}
	return "", fmt.Errorf("%s: no public address in the answer", p.Name)
}

// publicV4 keeps only an address the zone could carry an A record for.
func publicV4(s string) string {
	ip, err := netip.ParseAddr(strings.TrimSpace(s))
	if err != nil || !ip.Is4() || ip.IsPrivate() || ip.IsLoopback() || cgnat.Contains(ip) {
		return ""
	}
	return ip.String()
}
