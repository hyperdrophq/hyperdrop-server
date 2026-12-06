package provision

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

// ErrAuth marks an SSH handshake that failed because the server rejected the
// credentials. x/crypto/ssh exports no typed auth error, so the one substring
// check on its handshake message lives here; detect with errors.Is — the
// original error text is preserved.
var ErrAuth = errors.New("ssh authentication failed")

type authError struct{ cause error }

func (e *authError) Error() string   { return e.cause.Error() }
func (e *authError) Unwrap() []error { return []error{ErrAuth, e.cause} }

// classifyConnectError wraps credential rejections so callers can
// errors.Is(err, ErrAuth); everything else passes through untouched.
func classifyConnectError(err error) error {
	if err != nil && strings.Contains(err.Error(), "unable to authenticate") {
		return &authError{cause: err}
	}
	return err
}

// SSHDialer is the real transport. Host keys are verified trust-on-first-use
// (see hostkey.go): recorded on first contact with a new machine, checked on
// every dial after that. A nil HostKeys uses the default known_hosts file, so
// a caller cannot get an unverified dial by forgetting to set it.
type SSHDialer struct{ HostKeys *HostKeys }

func (d SSHDialer) Connect(host string, port int, user string, auth Auth) (Session, error) {
	var methods []ssh.AuthMethod
	// Offered FIRST when asked for: an agent key needs no prompt, and a box
	// that accepts it saves the user typing anything at all. Falls through to
	// the explicit credential below when the agent holds nothing the server
	// wants, so choosing it is never a dead end.
	if auth.Agent {
		if signers, err := agentSigners(); err != nil {
			return nil, err
		} else if len(signers) > 0 {
			methods = append(methods, ssh.PublicKeys(signers...))
		}
	}
	if auth.KeyPEM != "" {
		var signer ssh.Signer
		var err error
		if auth.KeyPassphrase != "" {
			signer, err = ssh.ParsePrivateKeyWithPassphrase([]byte(auth.KeyPEM), []byte(auth.KeyPassphrase))
		} else {
			signer, err = ssh.ParsePrivateKey([]byte(auth.KeyPEM))
		}
		if err != nil {
			return nil, fmt.Errorf("private key: %w", err)
		}
		methods = append(methods, ssh.PublicKeys(signer))
	} else if auth.Password != "" {
		methods = append(methods, ssh.Password(auth.Password))
	}
	if len(methods) == 0 {
		return nil, errors.New("no SSH credential: pick a password, a key, or your ssh-agent")
	}
	hk := d.HostKeys
	if hk == nil {
		hk = &HostKeys{}
	}
	client, err := ssh.Dial("tcp", net.JoinHostPort(host, strconv.Itoa(port)), &ssh.ClientConfig{
		User: user, Auth: methods, HostKeyCallback: hk.Callback(host, port), Timeout: 30 * time.Second,
	})
	if err != nil {
		return nil, classifyConnectError(err)
	}
	s := &sshSession{client: client, done: make(chan struct{})}
	go s.keepalive()
	return s, nil
}

// agentSigners reads the keys the user's ssh-agent already holds.
//
// The error text names the fix, because the two failures look identical from
// the outside and neither is obvious: no agent running at all, versus an agent
// with nothing loaded.
func agentSigners() ([]ssh.Signer, error) {
	sock := os.Getenv("SSH_AUTH_SOCK")
	if sock == "" {
		return nil, errors.New("no ssh-agent on this computer (SSH_AUTH_SOCK is not set): " +
			"start one, or pick a password or key file instead")
	}
	conn, err := net.Dial("unix", sock)
	if err != nil {
		return nil, fmt.Errorf("cannot reach the ssh-agent: %w", err)
	}
	// Deliberately not closed here: the signers stay valid only while the
	// connection is open, and the dial below uses them. The process is
	// short-lived and the socket goes with it.
	signers, err := agent.NewClient(conn).Signers()
	if err != nil {
		conn.Close()
		return nil, fmt.Errorf("cannot read keys from the ssh-agent: %w", err)
	}
	if len(signers) == 0 {
		conn.Close()
		return nil, errors.New("the ssh-agent holds no keys (ssh-add -l is empty): " +
			"add one with ssh-add, or pick a password or key file instead")
	}
	return signers, nil
}

type sshSession struct {
	client *ssh.Client
	done   chan struct{}
}

// keepalive pings the server every 15 s so a silently dropped connection is
// detected promptly; on the first failed ping it closes the client, which
// unblocks any Execute stuck in sess.Wait(). It stops when the session closes.
func (s *sshSession) keepalive() {
	t := time.NewTicker(15 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-s.done:
			return
		case <-t.C:
			if _, _, err := s.client.SendRequest("keepalive@openssh.com", true, nil); err != nil {
				s.client.Close()
				return
			}
		}
	}
}

func (s *sshSession) Upload(data []byte, remotePath string) error {
	return s.UploadProgress(data, remotePath, nil)
}

// uploadChunk is the write size of a progress-reporting upload. sftp pipelines
// its own packets, so the chunking costs nothing measurable; it only decides
// how often the caller hears about progress.
const uploadChunk = 128 << 10

// UploadProgress writes in chunks so the caller can report a moving
// percentage — the payload upload is the longest phase of an install on a
// home uplink, and one blocking Write made it invisible.
func (s *sshSession) UploadProgress(data []byte, remotePath string, onProgress func(done int64)) error {
	c, err := sftp.NewClient(s.client)
	if err != nil {
		return err
	}
	defer c.Close()
	// Create() sends neither O_EXCL nor a mode: it adopts an existing file,
	// keeping ITS owner and permissions, and otherwise lands 0666&~umask —
	// 0644 typically, which is world-readable for a file that carries
	// HYPERDROP_ADMIN_PASSWORD. Remove-then-O_EXCL guarantees we created what
	// we are about to write to, and the chmod happens before the first byte.
	_ = c.Remove(remotePath)
	f, err := c.OpenFile(remotePath, os.O_WRONLY|os.O_CREATE|os.O_EXCL)
	if err != nil {
		return err
	}
	if err := f.Chmod(0o600); err != nil {
		f.Close()
		return fmt.Errorf("securing %s: %w", remotePath, err)
	}
	var done int64
	for off := 0; off < len(data); off += uploadChunk {
		end := min(off+uploadChunk, len(data))
		n, err := f.Write(data[off:end])
		if err != nil {
			f.Close()
			return err
		}
		done += int64(n)
		if onProgress != nil {
			onProgress(done)
		}
	}
	if len(data) == 0 && onProgress != nil {
		onProgress(0)
	}
	return f.Close()
}

func (s *sshSession) Execute(cmd string, onLine func(string)) (int, error) {
	sess, err := s.client.NewSession()
	if err != nil {
		return -1, err
	}
	defer sess.Close()
	stdout, err := sess.StdoutPipe()
	if err != nil {
		return -1, err
	}
	stderr, err := sess.StderrPipe()
	if err != nil {
		return -1, err
	}
	if err := sess.Start(cmd); err != nil {
		return -1, err
	}
	done := make(chan struct{})
	go func() { scanLines(stderr, onLine); close(done) }()
	scanLines(stdout, onLine)
	<-done
	if err := sess.Wait(); err != nil {
		if ee, ok := err.(*ssh.ExitError); ok {
			return ee.ExitStatus(), nil
		}
		return -1, err
	}
	return 0, nil
}

func scanLines(r io.Reader, onLine func(string)) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
		if line := sc.Text(); line != "" {
			onLine(line)
		}
	}
}

func (s *sshSession) Close() {
	select {
	case <-s.done:
	default:
		close(s.done)
	}
	s.client.Close()
}
