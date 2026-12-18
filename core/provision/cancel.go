package provision

import (
	"context"
	"errors"
	"fmt"
	"time"
)

// connectTimeout bounds one dial, the TCP connection, the SSH handshake and
// the sign-in together: ssh.ClientConfig's own Timeout covers the TCP
// connection alone, so a box that accepts it and never finishes the
// handshake would otherwise hold the dial forever. It leaves room for a
// hardware key's touch.
var connectTimeout = 2 * time.Minute

// preflightTimeout bounds each short question asked before a run's work
// starts (the arch probe, the staging directory, uname and the sudo check):
// each answers in seconds on a working box.
var preflightTimeout = 2 * time.Minute

// orBackground is ctx, or context.Background() when ctx is nil.
func orBackground(ctx context.Context) context.Context {
	if ctx == nil {
		return context.Background()
	}
	return ctx
}

// runCtx runs fn, which works over session. When ctx ends first it closes
// session, which unblocks fn, and answers ctx.Err() without waiting for fn
// to return. A remote command fn started is not told to stop: a detached run
// keeps going on the box.
func runCtx(ctx context.Context, session Session, fn func() error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	done := make(chan error, 1)
	go func() { done <- fn() }()
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		session.Close()
		return ctx.Err()
	}
}

// ConnectContext dials through d, answering ctx.Err() as soon as ctx ends,
// and an error naming the host when the dial outlasts connectTimeout; a
// session the abandoned dial opens afterwards is closed when it arrives.
func ConnectContext(ctx context.Context, d Dialer, host string, port int, user string, auth Auth) (Session, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	dctx, cancel := context.WithTimeout(ctx, connectTimeout)
	defer cancel()
	type result struct {
		s   Session
		err error
	}
	ch := make(chan result, 1)
	go func() {
		s, err := d.Connect(host, port, user, auth)
		ch <- result{s, err}
	}()
	select {
	case r := <-ch:
		return r.s, r.err
	case <-dctx.Done():
		go func() {
			if r := <-ch; r.s != nil {
				r.s.Close()
			}
		}()
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		return nil, fmt.Errorf("%s did not answer the SSH connection within %s", host, connectTimeout)
	}
}

// ExecuteContext runs cmd, one short question, over session within ctx and
// preflightTimeout, closing session when either ends first. what names the
// question in the error a timeout answers. An abandoned command may still
// call onLine after ExecuteContext returned an error, so the caller reads
// nothing onLine writes once it has an error.
func ExecuteContext(ctx context.Context, session Session, what, cmd string, onLine func(string)) (int, error) {
	exit := 0
	if err := preflight(ctx, session, what, func() error {
		var err error
		exit, err = session.Execute(cmd, onLine)
		return err
	}); err != nil {
		return -1, err
	}
	return exit, nil
}

// preflight runs fn, one short question over session, through runCtx
// bounded by preflightTimeout as well as ctx; what names the question in the
// error a timeout answers.
func preflight(ctx context.Context, session Session, what string, fn func() error) error {
	pctx, cancel := context.WithTimeout(ctx, preflightTimeout)
	defer cancel()
	err := runCtx(pctx, session, fn)
	if err != nil && ctx.Err() == nil && errors.Is(err, context.DeadlineExceeded) {
		return fmt.Errorf("the server did not answer %s within %s", what, preflightTimeout)
	}
	return err
}

// sleepCtx waits d, or less when ctx ends first, and answers ctx.Err(). The
// Sleep test hook replaces the wait.
func (p *Provisioner) sleepCtx(ctx context.Context, d time.Duration) error {
	if p.Sleep != nil {
		p.Sleep(d)
		return ctx.Err()
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
