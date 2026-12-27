package metadb

import (
	"crypto/rand"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"errors"
	"math/big"
	"time"
)

// A device link is a signed-in device, a computer or a phone, signing
// another phone in, one row per link: minted by one device token, claimed by
// the first phone that presents its secret, approved on the minting device with the number the
// phone shows, and spent by the phone's poll, which mints the phone's token
// in the transaction that marks the link spent. A second claim, a wrong
// number or a deny burns it. Only the minting token reads or moves a link
// from the minting side, and deleting that token deletes the link.
//
// A link is live while its state is minted, claimed or approved and its
// expiry is ahead: 30 s unclaimed, renewed with a new secret for at most
// 3 minutes from the mint, then 5 minutes from the claim to the poll that
// collects the token, room for typing the number and an authenticator code. The raw secret and poll secret are answered once and
// never stored; the row keeps their hashes and the caller's keyed mark of
// the minting address. One live link per account: a mint deletes the
// account's others.

const (
	deviceLinkTTL      = 30 * time.Second
	deviceLinkWindow   = 3 * time.Minute
	deviceLinkClaimTTL = 5 * time.Minute
)

const (
	linkMinted   = "minted"
	linkClaimed  = "claimed"
	linkApproved = "approved"
	linkSpent    = "spent"
	linkBurned   = "burned"
	linkExpired  = "expired" // reported for a live state past its expiry, never stored
)

const liveLinkStates = `'minted', 'claimed', 'approved'`

// DeviceLink is one link as the device that minted it sees it.
type DeviceLink struct {
	ID, Username, MintedByToken, State string // State: minted|claimed|approved|spent|burned|expired
	ExpiresAt, WindowEndsAt            time.Time
	ClaimLabel, ClaimPlatform          string
	ClaimSameAddr                      bool
	// SteppedUp: the mint proved the account's password (and code), so
	// the approval asks for nothing more than the number.
	SteppedUp bool
}

// DeviceLinkClaim is what the claiming phone is answered: the pair it polls
// with, the number it shows, and whom it is signing in through.
type DeviceLinkClaim struct {
	LinkID              string // the link claimed, for the server's own bookkeeping
	ClaimID, PollSecret string
	Number              int
	Approver, Username  string // the minting token's label; the account
}

// deviceLinkRow is a row with the fields only the state machine reads.
type deviceLinkRow struct {
	DeviceLink
	mintedAddr, pollHash string
	number               int
}

func (r deviceLinkRow) live(now time.Time) bool {
	switch r.State {
	case linkMinted, linkClaimed, linkApproved:
		return now.Before(r.ExpiresAt)
	}
	return false
}

const deviceLinkCols = `id, username, minted_by_token, state, expires_at, window_ends_at,
	claim_label, claim_platform, claim_same_addr, minted_addr, claim_poll_hash, claim_number, stepped_up`

// deviceLinkWhere reads the one row matching where, or ErrDeviceLinkInvalid.
func deviceLinkWhere(tx *sql.Tx, where string, args ...any) (deviceLinkRow, error) {
	var r deviceLinkRow
	var expires, window int64
	var label, platform, pollHash sql.NullString
	var sameAddr, steppedUp sql.NullBool
	var number sql.NullInt64
	err := tx.QueryRow(`SELECT `+deviceLinkCols+` FROM device_links WHERE `+where, args...).Scan(
		&r.ID, &r.Username, &r.MintedByToken, &r.State, &expires, &window,
		&label, &platform, &sameAddr, &r.mintedAddr, &pollHash, &number, &steppedUp)
	if errors.Is(err, sql.ErrNoRows) {
		return deviceLinkRow{}, ErrDeviceLinkInvalid
	}
	if err != nil {
		return deviceLinkRow{}, err
	}
	r.ExpiresAt, r.WindowEndsAt = fromNS(expires), fromNS(window)
	r.ClaimLabel, r.ClaimPlatform, r.ClaimSameAddr = label.String, platform.String, sameAddr.Bool
	r.pollHash, r.number = pollHash.String, int(number.Int64)
	r.SteppedUp = steppedUp.Bool
	return r, nil
}

// ownDeviceLink reads link id of account name, for the token that minted it only.
func ownDeviceLink(tx *sql.Tx, name, tokenID, id string) (deviceLinkRow, error) {
	return deviceLinkWhere(tx, `id = ? AND username = ? AND minted_by_token = ?`, id, name, tokenID)
}

func setLinkState(tx *sql.Tx, id, state string) error {
	_, err := tx.Exec(`UPDATE device_links SET state = ? WHERE id = ?`, state, id)
	return err
}

// randomSecret is 32 random bytes as unpadded base64url.
func randomSecret() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

// RandomLinkNumber is a uniform integer in 10..99, the two-digit number a
// sign-in shows on one device for its owner to type on the other.
func RandomLinkNumber() int {
	n, err := rand.Int(rand.Reader, big.NewInt(90))
	if err != nil {
		panic(err)
	}
	return 10 + int(n.Int64())
}

// MintDeviceLink starts a link from token tokenID of account name, deleting
// the account's other live links, and answers it with its raw secret.
// addrMark is the caller's keyed mark of the request's address (an HMAC
// under the volume secret), stored as given: an address hashed without a
// key is no secret, since the IPv4 space can be enumerated. steppedUp
// records that the caller proved the password (and code) for this mint.
func (db *DB) MintDeviceLink(name, tokenID, addrMark string, steppedUp bool, now time.Time) (link DeviceLink, secret string, err error) {
	err = db.write(func(tx *sql.Tx) error {
		var n int
		if err := tx.QueryRow(`SELECT count(*) FROM tokens WHERE id = ? AND username = ?`, tokenID, name).Scan(&n); err != nil {
			return err
		}
		if n == 0 {
			return ErrDeviceLinkInvalid
		}
		if _, err := tx.Exec(`DELETE FROM device_links WHERE username = ? AND state IN (`+liveLinkStates+`)`, name); err != nil {
			return err
		}
		secret = randomSecret()
		link = DeviceLink{
			ID: randomHex(16), Username: name, MintedByToken: tokenID, State: linkMinted,
			ExpiresAt: now.Add(deviceLinkTTL).UTC(), WindowEndsAt: now.Add(deviceLinkWindow).UTC(),
			SteppedUp: steppedUp,
		}
		var stepped any
		if steppedUp {
			stepped = 1
		}
		_, err := tx.Exec(`INSERT INTO device_links(id, username, minted_by_token, secret_hash, minted_addr,
			state, expires_at, window_ends_at, created_at, stepped_up) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			link.ID, name, tokenID, TokenHash(secret), addrMark,
			linkMinted, toNS(link.ExpiresAt), toNS(link.WindowEndsAt), toNS(now), stepped)
		return err
	})
	if err != nil {
		return DeviceLink{}, "", err
	}
	return link, secret, nil
}

// RenewDeviceLink gives an unclaimed link a new secret and a new 30 s,
// never past the end of its window; the old secret stops working.
func (db *DB) RenewDeviceLink(name, tokenID, id string, now time.Time) (link DeviceLink, secret string, err error) {
	err = db.write(func(tx *sql.Tx) error {
		r, err := ownDeviceLink(tx, name, tokenID, id)
		if err != nil {
			return err
		}
		if r.State != linkMinted || !now.Before(r.WindowEndsAt) {
			return ErrDeviceLinkInvalid
		}
		expires := now.Add(deviceLinkTTL).UTC()
		if expires.After(r.WindowEndsAt) {
			expires = r.WindowEndsAt
		}
		secret = randomSecret()
		if _, err := tx.Exec(`UPDATE device_links SET secret_hash = ?, expires_at = ? WHERE id = ?`,
			TokenHash(secret), toNS(expires), id); err != nil {
			return err
		}
		link = r.DeviceLink
		link.ExpiresAt = expires
		return nil
	})
	if err != nil {
		return DeviceLink{}, "", err
	}
	return link, secret, nil
}

// DeviceLinkFor reads a link for the token that minted it, reporting a live
// state past its expiry as expired.
func (db *DB) DeviceLinkFor(name, tokenID, id string, now time.Time) (link DeviceLink, err error) {
	err = db.read(func(tx *sql.Tx) error {
		r, err := ownDeviceLink(tx, name, tokenID, id)
		if err != nil {
			return err
		}
		link = r.DeviceLink
		if !r.live(now) && (r.State == linkMinted || r.State == linkClaimed || r.State == linkApproved) {
			link.State = linkExpired
		}
		return nil
	})
	if err != nil {
		return DeviceLink{}, err
	}
	return link, nil
}

// ClaimDeviceLink is a phone presenting a link's secret. The first claim of
// a live unclaimed link wins and starts its 5 minutes; a claim of a link already
// claimed or approved burns it, so a leaked code shows itself instead of
// racing the owner's phone. addrMark is the claiming request's address,
// marked as MintDeviceLink's was.
func (db *DB) ClaimDeviceLink(secret, label, platform, addrMark string, now time.Time) (DeviceLinkClaim, error) {
	var claim DeviceLinkClaim
	burned := false
	err := db.write(func(tx *sql.Tx) error {
		r, err := deviceLinkWhere(tx, `secret_hash = ?`, TokenHash(secret))
		if err != nil {
			return err
		}
		switch {
		case r.State == linkMinted && r.live(now):
		case r.State == linkClaimed || r.State == linkApproved:
			burned = true
			return setLinkState(tx, r.ID, linkBurned)
		default:
			return ErrDeviceLinkInvalid
		}
		if err := tx.QueryRow(`SELECT label FROM tokens WHERE id = ?`, r.MintedByToken).Scan(&claim.Approver); err != nil {
			return err
		}
		claim.LinkID = r.ID
		claim.ClaimID, claim.PollSecret, claim.Number, claim.Username = randomHex(16), randomSecret(), RandomLinkNumber(), r.Username
		_, err = tx.Exec(`UPDATE device_links SET state = ?, expires_at = ?, claim_id = ?, claim_poll_hash = ?,
			claim_label = ?, claim_platform = ?, claim_number = ?, claim_same_addr = ?, claimed_at = ? WHERE id = ?`,
			linkClaimed, toNS(now.Add(deviceLinkClaimTTL)), claim.ClaimID, TokenHash(claim.PollSecret),
			clampLabel(label), platform, claim.Number, addrMark == r.mintedAddr, toNS(now), r.ID)
		return err
	})
	if err == nil && burned {
		err = ErrDeviceLinkInvalid
	}
	if err != nil {
		return DeviceLinkClaim{}, err
	}
	return claim, nil
}

// claimedLink reads link id for the token that minted it and judges number
// against it: a link that is not live and claimed is ErrDeviceLinkInvalid,
// and another number burns the link and reports burned.
func claimedLink(tx *sql.Tx, name, tokenID, id string, number int, now time.Time) (r deviceLinkRow, burned bool, err error) {
	r, err = ownDeviceLink(tx, name, tokenID, id)
	if err != nil {
		return r, false, err
	}
	if r.State != linkClaimed || !r.live(now) {
		return r, false, ErrDeviceLinkInvalid
	}
	if number != r.number {
		return r, true, setLinkState(tx, id, linkBurned)
	}
	return r, false, nil
}

// MatchDeviceLinkNumber checks the number typed on the minting device
// against a live claimed link without approving it, answering whether the
// link was stepped up. Another number burns the link and answers
// ErrDeviceLinkWrongNumber, as ApproveDeviceLink does, so the number is
// judged before anything else the approval asks for.
func (db *DB) MatchDeviceLinkNumber(name, tokenID, id string, number int, now time.Time) (steppedUp bool, err error) {
	wrong := false
	err = db.write(func(tx *sql.Tx) error {
		r, burned, err := claimedLink(tx, name, tokenID, id, number, now)
		if err != nil {
			return err
		}
		if burned {
			wrong = true
			return nil
		}
		steppedUp = r.SteppedUp
		return nil
	})
	if err == nil && wrong {
		return false, ErrDeviceLinkWrongNumber
	}
	return steppedUp, err
}

// ApproveDeviceLink is the minting device approving a live claimed link
// with the number the phone shows. Another number burns the link and
// answers ErrDeviceLinkWrongNumber.
func (db *DB) ApproveDeviceLink(name, tokenID, id string, number int, now time.Time) error {
	wrong := false
	err := db.write(func(tx *sql.Tx) error {
		_, burned, err := claimedLink(tx, name, tokenID, id, number, now)
		if err != nil {
			return err
		}
		if burned {
			wrong = true
			return nil
		}
		return setLinkState(tx, id, linkApproved)
	})
	if err == nil && wrong {
		return ErrDeviceLinkWrongNumber
	}
	return err
}

// BurnDeviceLink is the minting device denying a link in any state before
// spent.
func (db *DB) BurnDeviceLink(name, tokenID, id string) error {
	return db.write(func(tx *sql.Tx) error {
		res, err := tx.Exec(`UPDATE device_links SET state = ? WHERE id = ? AND username = ? AND minted_by_token = ?
			AND state IN (`+liveLinkStates+`)`, linkBurned, id, name, tokenID)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrDeviceLinkInvalid
		}
		return nil
	})
}

// SpendDeviceLink is the claiming phone's poll. A live claimed link answers
// pending; a live approved one mints the phone's token, labelled with the
// claim, recording the minting token as its approver and ending no later
// than it (approverEnd), and marks the link spent in the same transaction,
// so a link yields at most one token. A minting token that has ended
// approves nothing (ErrDeviceLinkInvalid). Refused with ErrInactive for a
// disabled or expired account.
func (db *DB) SpendDeviceLink(claimID, pollSecret string, now time.Time) (u User, token string, pending bool, err error) {
	err = db.write(func(tx *sql.Tx) error {
		r, err := deviceLinkWhere(tx, `claim_id = ?`, claimID)
		if err != nil {
			return err
		}
		if subtle.ConstantTimeCompare([]byte(r.pollHash), []byte(TokenHash(pollSecret))) != 1 || !r.live(now) {
			return ErrDeviceLinkInvalid
		}
		switch r.State {
		case linkClaimed:
			pending = true
			return nil
		case linkApproved:
		default:
			return ErrDeviceLinkInvalid
		}
		if u, err = scanUser(tx, r.Username); err != nil {
			return err
		}
		if !u.Active(now) {
			return ErrInactive
		}
		end, ended, err := approverEnd(tx, r.MintedByToken, now)
		if err != nil {
			return err
		}
		if ended {
			return ErrDeviceLinkInvalid
		}
		if token, err = insertToken(tx, r.Username, r.ClaimLabel, now, r.MintedByToken); err != nil {
			return err
		}
		platform := r.ClaimPlatform
		if !clientPlatformShape.MatchString(platform) {
			platform = ""
		}
		var endAt any
		if end != nil {
			endAt = toNS(*end)
		}
		if _, err := tx.Exec(`UPDATE tokens SET via_token = ?1, sign_in_method = ?2, client_platform = ?3,
			approved_by_label = (SELECT label FROM tokens WHERE id = ?1), expires_at = ?5 WHERE sha256 = ?4`,
			r.MintedByToken, SignInMethodApproved, platform, TokenHash(token), endAt); err != nil {
			return err
		}
		if err := setLinkState(tx, r.ID, linkSpent); err != nil {
			return err
		}
		u, err = scanUser(tx, r.Username)
		return err
	})
	if err != nil {
		return User{}, "", false, err
	}
	if pending {
		return User{}, "", true, nil
	}
	return u, token, false, nil
}

// PruneDeviceLinks deletes every link created before olderThan, whatever
// its state, and answers how many.
func (db *DB) PruneDeviceLinks(olderThan time.Time) (int, error) {
	return db.execCount(`DELETE FROM device_links WHERE created_at < ?`, toNS(olderThan))
}
