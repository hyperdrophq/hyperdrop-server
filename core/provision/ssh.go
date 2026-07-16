package provision

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"strconv"
	"time"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
)

// SSHDialer is the real transport. Host keys are not verified — provisioning
// targets are fresh VPSes contacted for the first time.
type SSHDialer struct{}

func (SSHDialer) Connect(host string, port int, user string, auth Auth) (Session, error) {
	var methods []ssh.AuthMethod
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
	} else {
		methods = append(methods, ssh.Password(auth.Password))
	}
	client, err := ssh.Dial("tcp", net.JoinHostPort(host, strconv.Itoa(port)), &ssh.ClientConfig{
		User: user, Auth: methods, HostKeyCallback: ssh.InsecureIgnoreHostKey(), Timeout: 30 * time.Second,
	})
	if err != nil {
		return nil, err
	}
	return &sshSession{client: client}, nil
}

type sshSession struct{ client *ssh.Client }

func (s *sshSession) Upload(data []byte, remotePath string) error {
	c, err := sftp.NewClient(s.client)
	if err != nil {
		return err
	}
	defer c.Close()
	f, err := c.Create(remotePath)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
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

func (s *sshSession) Close() { s.client.Close() }
