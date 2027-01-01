package checks

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"syscall"
	"time"
)

// UserAgent is sent on every request. It identifies the tool and nothing else.
const UserAgent = "transmog"

// maxSmallBody caps responses we parse (IP echoes, Plex identity). Anything
// larger is not the endpoint we think it is, e.g. a captive portal page.
const maxSmallBody = 4 << 10

// errBodyTooLarge means a response exceeded maxSmallBody.
var errBodyTooLarge = errors.New("response body too large")

// NewHTTPClient returns a client for measuring our own network path.
//
//   - network pins the address family: "tcp4", "tcp6" or "tcp".
//   - Proxy is nil: HTTPS_PROXY in the environment must never change which
//     path we measure (a proxy would make us report the proxy's egress).
//   - Redirects are not followed: a redirect means we are not talking to the
//     endpoint we meant to (captive portals redirect everything).
//   - TLS verification uses the system roots and is never disabled.
func NewHTTPClient(network string, timeout time.Duration) *http.Client {
	return NewHTTPClientControl(network, timeout, nil)
}

// NewHTTPClientControl is NewHTTPClient with a socket control function, for
// example platform.MarkControl to route around the tunnel.
func NewHTTPClientControl(network string, timeout time.Duration, control func(network, address string, c syscall.RawConn) error) *http.Client {
	return newHTTPClient(network, timeout, &net.Dialer{Timeout: timeout, Control: control}, control)
}

// NewHTTPClientVia is NewHTTPClient with a socket control function on the
// connections only: name lookups take the system's usual path. It is for
// platform.BindControl: a lookup bound to a tunnel interface could not
// reach the router's own resolver, and where a name resolves does not
// change which path the connection measures.
func NewHTTPClientVia(network string, timeout time.Duration, control func(network, address string, c syscall.RawConn) error) *http.Client {
	return newHTTPClient(network, timeout, &net.Dialer{Timeout: timeout, Control: control}, nil)
}

// NewHTTPClientFrom is NewHTTPClient with connections sent from local, for
// example the router's LAN address, so a probe takes the path a device on
// its Wi-Fi would.
func NewHTTPClientFrom(network string, timeout time.Duration, local netip.Addr) *http.Client {
	return newHTTPClient(network, timeout, &net.Dialer{Timeout: timeout, LocalAddr: &net.TCPAddr{IP: local.AsSlice()}}, nil)
}

func newHTTPClient(network string, timeout time.Duration, dialer *net.Dialer, control func(network, address string, c syscall.RawConn) error) *http.Client {
	if control != nil {
		// Name lookups take the same path as the connections they serve.
		dialer.Resolver = &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
			d := net.Dialer{Timeout: timeout, Control: control}
			return d.DialContext(ctx, network, addr)
		}}
	}
	transport := &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
			return dialer.DialContext(ctx, network, addr)
		},
		TLSHandshakeTimeout: timeout,
		DisableKeepAlives:   true,
	}
	return &http.Client{
		Transport: transport,
		Timeout:   timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// getSmall performs a GET and returns the body if the status is 200 and the
// body fits in maxSmallBody.
func getSmall(ctx context.Context, client *http.Client, url string) ([]byte, error) {
	body, _, err := getSmallHeader(ctx, client, url)
	return body, err
}

// getSmallHeader is getSmall that also returns the response headers.
func getSmallHeader(ctx context.Context, client *http.Client, url string) ([]byte, http.Header, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, nil, err
	}
	req.Header.Set("User-Agent", UserAgent)

	resp, err := client.Do(req)
	if err != nil {
		return nil, nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, resp.Header, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxSmallBody+1))
	if err != nil {
		return nil, resp.Header, err
	}
	if len(body) > maxSmallBody {
		return nil, resp.Header, errBodyTooLarge
	}
	return body, resp.Header, nil
}
