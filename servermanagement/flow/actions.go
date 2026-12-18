package flow

import (
	"context"
	"time"

	"hyperdrop/core/agents"
	"hyperdrop/servermanagement/servers"
)

// ConnectForm is the SSH connection the person typed. Auth is "password",
// "key" or "agent".
type ConnectForm struct {
	Host          string
	Port          int
	User          string
	Auth          string
	Password      string
	KeyPath       string
	KeyPassphrase string
	// HostKey is the SSH host key fingerprint (SHA256:...) the box must
	// present; empty means the one Server Management recorded for the box, or
	// trust on first use when it recorded none. It never replaces a
	// recorded key by itself.
	HostKey string
	// AdoptHostKey makes a check trust HostKey as the box's new key in
	// place of the one recorded for it (known_hosts and the listed row). A
	// Server Management window sets it, and only once a person confirmed that
	// key, which the box itself presented; nothing an agent sends sets it.
	AdoptHostKey bool
}

type CheckResult struct {
	Uname string
	Sudo  string // "root", "ok"
	// Log is the tail of the installed server's own log, read with
	// `hyperdrop-server logs` over the same session; empty on a box with
	// no server binary.
	Log string
}

// InstallForm is a provisioning run: the connection plus the domain. Domain
// is the full name (a free name arrives as <name>.hyperdrop.link).
// AutoUpdate and AuditLog are the new server's automatic-update and audit
// log choices, which a server that already has an administrator ignores,
// keeping the switches it has. Both travel to the box as stated: an
// AuditLog of false is an explicit off, since a server left without a choice
// keeps an audit log.
type InstallForm struct {
	ConnectForm
	Domain     string
	FreeName   bool
	AdminUser  string
	ResetAdmin bool
	AutoUpdate bool
	AuditLog   bool
}

// Event is one progress line of a run: step, phase, output, done,
// reconnect, record, dns-pending, hostkey.
type Event struct {
	Kind   string
	N, Of  int
	Label  string
	Line   string
	Done   int64
	Total  int64
	Record *Record
}

// Question is a question the run asks mid-flight: kind "admin-exists" or
// "totp". Account is the account a "totp" question asks the code for, and
// Purpose what the code is for: "" signs in, PurposeClaim confirms a free
// name's claim.
type Question struct {
	Kind           string   `json:"kind"`
	Admins         []string `json:"admins,omitempty"`
	CurrentDomain  string   `json:"currentDomain,omitempty"`
	DomainChanging bool     `json:"domainChanging,omitempty"`
	Retry          bool     `json:"retry,omitempty"`
	Account        string   `json:"account,omitempty"`
	Purpose        string   `json:"purpose,omitempty"`
}

// PurposeClaim is a "totp" question's Purpose when the code confirms a free
// name's claim.
const PurposeClaim = "claim"

// Answer is one of the flow's answers to a mid-install question: "reset",
// "reset-keep-domain", "cancel", or "code:<digits>".
type Answer string

// Installed is a finished run: the server's URL, the account it signed in
// as, and the sign-in the flow holds in memory. No screen shows APIBase.
type Installed struct {
	BaseURL string // the address links use
	// APIBase is the address the run's sign-in talks to: an install signs in
	// at the server's IP, which answers before the domain resolves. Empty
	// means BaseURL.
	APIBase  string
	Username string
	Password string // the admin password, in memory until the done screen
	// TwoFactor is true when the account has a second factor, so a gated
	// change asks for a fresh authenticator code.
	TwoFactor  bool
	Token      string // the run's sign-in, in memory until SignOut
	DNSPending bool
	// KeptDomain is true when the install kept the domain the box already
	// served instead of the one typed on the domain screen.
	KeptDomain bool
	// ServerID and Version are the installed server's identity, read from
	// /api/health over the address the run signed in at; both are empty
	// when it did not answer.
	ServerID string
	Version  string
	// AuditLog is the audit log's switch as the installed server reports it
	// after the run's sign-in (GET /api/server/settings), which a box that
	// already had an administrator keeps whatever the install chose; nil
	// when the server did not answer.
	AuditLog *bool
}

type Availability struct{ Available bool }

// Claim is a free-name claim's outcome: connected, awaiting the owner's
// approval at ApprovalURL, or taken by somebody else.
type Claim struct {
	Configured  bool
	FQDN        string
	ApprovalURL string
	// ApprovalExpires is when the approval link stops working; zero when
	// the names service named no expiry.
	ApprovalExpires time.Time
	Taken           bool
}

// ResetResult is a finished second-factor reset: the account it acted on,
// and whether that account had no second factor to begin with.
type ResetResult struct {
	Account    string
	AlreadyOff bool
}

// RescueAccount is one account an account rescue lists: Role is "admin" or
// "user"; Standing is "active", "suspended", "expired", or "unknown" on a
// server too old to say; TwoFactor is "on", "off", or "" on a server too
// old to say.
type RescueAccount struct {
	Name      string `json:"name"`
	Role      string `json:"role"`
	Standing  string `json:"standing"`
	TwoFactor string `json:"twoFactor,omitempty"`
	// Unlisted is a name typed for a server that lists administrators only
	// (AccountList.AdminsOnly): only its second factor can be turned off.
	Unlisted bool `json:"unlisted,omitempty"`
}

// AccountList is what an account rescue's read pass found on a box: the
// server's version, the identity derived from its volume (empty on a box
// with no volume yet) and its accounts. AdminsOnly is set on a server too
// old to list anyone but its administrators, and Note is then the sentence
// that says so and how to reach the rest. Hidden is the sentence naming
// how many accounts the list leaves out because no rescue command can
// carry their names, empty when it leaves out none.
type AccountList struct {
	Version    string          `json:"serverVersion"`
	ServerID   string          `json:"serverID,omitempty"`
	AdminsOnly bool            `json:"adminsOnly,omitempty"`
	Note       string          `json:"note,omitempty"`
	Hidden     string          `json:"hidden,omitempty"`
	Accounts   []RescueAccount `json:"accounts"`
}

// Find answers the listed account named name.
func (l AccountList) Find(name string) (RescueAccount, bool) {
	for _, a := range l.Accounts {
		if a.Name == name {
			return a, true
		}
	}
	return RescueAccount{}, false
}

// RescueRequest is what an account rescue changes: the account, its new
// password ("" keeps the password) and whether its second factor is turned
// off. ExpectServerID holds the box to the identity the read pass found;
// empty falls back to the identity a listed row records.
type RescueRequest struct {
	Account        string
	NewPassword    string
	ClearTwoFactor bool
	ExpectServerID string
}

// RescueResult is a finished account rescue: the account as listed, the
// server's version, whether it lists administrators only, and what changed.
// A factor that was already off is not TwoFactorCleared.
type RescueResult struct {
	Account          RescueAccount
	Version          string
	AdminsOnly       bool
	PasswordSet      bool
	TwoFactorCleared bool
}

// AutoUpdateState is a server's automatic-update switch: On, and
// Unavailable, the sentence that says why the server cannot install updates
// on its own (a NAS, a build or a box without the updater), empty when it
// can. Version is the server's version when the way it was read names it.
type AutoUpdateState struct {
	On          bool
	Unavailable string
	Version     string
}

// CodedError is a coded refusal with its machine code.
type CodedError struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

func (e *CodedError) Error() string { return e.Message }

// HostKeyChanged is a dial refused because the box presented another SSH
// host key than the one Server Management recorded for it (in known_hosts, or on
// its listed row), or refused before dialing because a fingerprint given
// for it disagrees with that record. It is the coded error
// host-key-changed, and its message names the host and never a
// fingerprint. Presented is the key the box offered, empty when nothing
// was dialed: a Server Management window shows it for a person to confirm, and
// nothing else passes it on.
type HostKeyChanged struct {
	// Host is the box's host:port.
	Host      string
	Recorded  string
	Presented string
}

func (e *HostKeyChanged) Error() string { return e.coded().Message }

// Unwrap is the coded error host-key-changed, so errors.As finds its code.
func (e *HostKeyChanged) Unwrap() error { return e.coded() }

func (e *HostKeyChanged) coded() *CodedError {
	return &CodedError{Code: "host-key-changed", Message: "the SSH host key of " + e.Host +
		" is not the one Server Management recorded for it, so nothing was sent to it; if the box was rebuilt on purpose, a person confirms its new key in Server Management: Check on its row in the list, or Add existing for a server that is not listed, shows the key the box presents and asks to trust it"}
}

// Actions is every side effect the flow performs. The shipped implementation
// is package native; tests use a fake.
type Actions interface {
	SSHKeys(ctx context.Context) []string
	Check(ctx context.Context, f ConnectForm) (CheckResult, error)
	Provision(ctx context.Context, f InstallForm, onEvent func(Event), ask func(Question) Answer) (Installed, error)
	NameAvailable(ctx context.Context, name string) (Availability, error)
	// ClaimName claims the free name for the server in is signed in to.
	// code is a fresh authenticator code the person typed, "" when none
	// was: a claim that needs one sends nothing, answers from the server's
	// free name when the server holds name or has a claim of it pending,
	// and otherwise answers a CodedError totp-required; one whose code was
	// refused answers totp-invalid (ClaimAsking asks for it).
	ClaimName(ctx context.Context, name string, in Installed, code string) (Claim, error)
	// SignIn signs in to a server installed elsewhere, holding the token in memory.
	SignIn(ctx context.Context, server, user, password string) (Installed, error)
	// SignOut revokes in's token.
	SignOut(ctx context.Context, in Installed) error
	// ResetSecondFactor turns account's second factor off over SSH; account
	// names the account the box resets. Each step arrives on onEvent.
	ResetSecondFactor(ctx context.Context, f ConnectForm, account string, onEvent func(Event)) (ResetResult, error)
	// ListAccounts reads the box's accounts over SSH while its service keeps
	// running. Each step arrives on onEvent.
	ListAccounts(ctx context.Context, f ConnectForm, onEvent func(Event)) (AccountList, error)
	// RescueAccount sets an account's password, turns its second factor
	// off, or both, over SSH, stopping the service once. Each step arrives
	// on onEvent. A refused password is a CodedError whose code is the
	// server's (password-too-short, password-too-long, password-common).
	RescueAccount(ctx context.Context, f ConnectForm, r RescueRequest, onEvent func(Event)) (RescueResult, error)
	// Uninstall removes HyperDrop from the box over SSH; purge also deletes
	// the data directory and the service user. Each step arrives on onEvent.
	Uninstall(ctx context.Context, f ConnectForm, purge bool, onEvent func(Event)) error
	// JoinCode encodes a server, a login and its password as the join code
	// the app accepts, and the hyperdrop:// link that carries it.
	JoinCode(ctx context.Context, server, user, password string) (code, link string, err error)
	// PublicIP is this network's public IPv4, as the names service sees it.
	PublicIP(ctx context.Context) (string, error)
	// AdminSignIn signs in to server as user with the password and, for an
	// account with a second factor, its authenticator code, holding the token
	// in memory. A server whose health names another serverID than
	// expectServerID (the listed row's; "" checks nothing) is refused
	// server-changed before the password is sent. An account that is not an
	// administrator is signed out again and refused with code not-admin; a
	// missing or wrong code is refused totp-required or totp-invalid.
	AdminSignIn(ctx context.Context, server, expectServerID, user, password, code string) (Installed, error)
	// AutoUpdateAsAdmin reads the server's automatic-update switch over in's
	// sign-in, or turns it on or off when set is not nil. The change confirms
	// with the password in in and, for an account with a second factor, code,
	// a fresh authenticator code (the sign-in's was spent); a missing or
	// wrong code is refused totp-required or totp-invalid.
	AutoUpdateAsAdmin(ctx context.Context, in Installed, set *bool, code string) (AutoUpdateState, error)
	// AutoUpdateOverSSH reads the box's automatic-update switch over SSH, or
	// turns it on or off when set is not nil. Each step arrives on onEvent.
	AutoUpdateOverSSH(ctx context.Context, f ConnectForm, set *bool, onEvent func(Event)) (AutoUpdateState, error)
	// AddExisting adds a server installed elsewhere to Server Management's list:
	// it checks the SSH connection, probes the server's identity and saves
	// the row, which holds no secret.
	AddExisting(ctx context.Context, f ConnectForm) (servers.Row, error)
}

// Connectors connects AI agents to Server Management's own MCP server. The
// shipped implementation is native.Connectors over core/agents; tests use a
// fake.
type Connectors interface {
	// List is every agent's row; its self-checks may take several seconds.
	List(ctx context.Context) []agents.Status
	// Plan says what connecting or disconnecting agent id would do, without
	// running or writing anything.
	Plan(id, op string) (agents.Change, error)
	// Apply carries out c, the change the person was shown, and refuses
	// "config-changed" when a fresh plan differs from it.
	Apply(ctx context.Context, c agents.Change) error
	// Generic is the command any other agent runs to start the server, and
	// the mcpServers snippet for an agent that reads that shape.
	Generic() (command, snippet string)
	// Connected names the agents whose entry runs this Server Management's MCP
	// server. It reads the agents' files and runs no self-check.
	Connected(ctx context.Context) []string
}

// ServerStatus is a listed server's live state: State is "online",
// "unreachable" or "changed" (it answers with another identity than the
// row records); Version and ServerID are what it reports; Latest is the
// newest released server when that is newer than Version.
type ServerStatus struct {
	State, Version, ServerID, Latest string
}

// ServerList is Server Management's list of the servers it installed or added.
// The shipped implementation is native.List over servers.json; tests use a
// fake.
type ServerList interface {
	// Load reads the rows.
	Load() ([]servers.Row, error)
	// Probe answers one status per row, in order; it is bounded, so a
	// server that never answers holds it for tens of seconds at most.
	Probe(ctx context.Context, rows []servers.Row) []ServerStatus
	// Forget removes the row for host and port; the server is not touched.
	Forget(host string, port int) error
	// Repin records the identity and version the listed server at host and
	// port reports, after a successful SSH check of it; it answers whether
	// it wrote.
	Repin(ctx context.Context, host string, port int) (servers.Row, bool, error)
}
