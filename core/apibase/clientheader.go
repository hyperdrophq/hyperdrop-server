package apibase

import (
	"context"
	"net/http"
	"runtime"

	"hyperdrop/core/compatwindow"
)

// ClientPlatform names the platform this client runs on, as the server
// records it per token: macos, linux, windows.
var ClientPlatform = platformName()

func platformName() string {
	if runtime.GOOS == "darwin" {
		return "macos"
	}
	return runtime.GOOS
}

// ClientHeaderValue is what every authenticated request says about this
// client (X-HyperDrop-Client), so an admin can see which accounts run an app
// the server is behind. The version is the contract this build ships.
func ClientHeaderValue() string { return compatwindow.Contract + " " + ClientPlatform }

// Authorize sets the bearer token and X-HyperDrop-Client on a request bound
// for this client's own server. Every request that carries the account's
// token, whether built by do/DoTimeout or by hand for a stream or a proxied
// fetch, goes through this one place, so the server never sees a bearer
// header without the client identifying itself.
func (c *Client) Authorize(req *http.Request) {
	req.Header.Set("Authorization", "Bearer "+c.Token)
	identify(req)
}

// identify sets X-HyperDrop-Client alone, for a request that carries no
// token.
func identify(req *http.Request) { req.Header.Set("X-HyperDrop-Client", ClientHeaderValue()) }

type answerDateKey struct{}

// WithAnswerDate marks a context so that do keeps in date the Date header of
// the answer it reads, the server's clock as it answered; "" without one.
func WithAnswerDate(ctx context.Context, date *string) context.Context {
	return context.WithValue(ctx, answerDateKey{}, date)
}

type identifiedKey struct{}

// Identified marks a context so that do sends X-HyperDrop-Client on an
// unauthenticated request. The device-link claim and poll use it: the server
// records the claiming phone's platform from that header.
func Identified(ctx context.Context) context.Context {
	return context.WithValue(ctx, identifiedKey{}, true)
}
