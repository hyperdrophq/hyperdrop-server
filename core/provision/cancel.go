package provision

import (
	"context"
	"time"
)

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

// connectCtx dials through d, answering ctx.Err() as soon as ctx ends; a
// session the abandoned dial opens afterwards is closed when it arrives.
func connectCtx(ctx context.Context, d Dialer, host string, port int, user string, auth Auth) (Session, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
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
	case <-ctx.Done():
		go func() {
			if r := <-ch; r.s != nil {
				r.s.Close()
			}
		}()
		return nil, ctx.Err()
	}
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
