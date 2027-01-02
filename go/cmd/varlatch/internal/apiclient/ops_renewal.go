// SPDX-License-Identifier: Apache-2.0

package apiclient

import (
	"context"
	"net/url"
)

// token is the bearer a request presents.
func (c *Client) token() string {
	if c.opts.TokenFunc != nil {
		return c.opts.TokenFunc()
	}
	return c.opts.Token
}

// RequestBytes sends body exactly as given (nil for none, with no
// Content-Type), with the client's token and User-Agent and the extra
// headers, once: no maintenance wait, no step-up handling. The answer is
// read as Request reads it. Remote renewal's machine routes (ADR-0074
// Decision 2) sign the body's hash, so it must not be re-serialized.
func (c *Client) RequestBytes(ctx context.Context, method, path string, body []byte, headers []Header) (any, error) {
	var list [][2]string
	if token := c.token(); token != "" {
		list = append(list, [2]string{"Authorization", "Bearer " + token})
	}
	if c.opts.UserAgent != "" {
		list = append(list, [2]string{"User-Agent", c.opts.UserAgent})
	}
	if body != nil {
		list = append(list, [2]string{"Content-Type", "application/json"})
	}
	for _, h := range headers {
		list = append(list, [2]string{h.Name, h.Value})
	}
	for i, h := range list {
		value, err := headerValue(h[0], h[1])
		if err != nil {
			return nil, err
		}
		list[i][1] = value
	}
	res, err := c.transport.Do(ctx, Request{Method: method, URL: c.server + path, Headers: list, Body: body})
	if err != nil {
		return nil, err
	}
	return finish(res)
}

// RequestPath is the path the server sees for a request to path: the
// server URL's own path (an installation served under one) and path, no
// query.
func (c *Client) RequestPath(path string) string {
	u, err := url.Parse(c.server + path)
	if err != nil {
		return path
	}
	return u.Path
}
