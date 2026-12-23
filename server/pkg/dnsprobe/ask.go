package dnsprobe

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"time"

	"github.com/openctemio/contract/dnsposture"
)

// firstTry is how long the first datagram of a question may stay unanswered
// before the question is sent once more.
const firstTry = 2 * time.Second

// Ask asks one question of the contract's collector (dnsposture.Asker), at
// most twice. A question that names a server goes there without recursion, on
// port 53, under the same address policy as QueryServer.
func (c *Client) Ask(ctx context.Context, q dnsposture.Question) (dnsposture.Reply, error) {
	server := c.server
	if q.Server != "" {
		addr := net.ParseIP(q.Server) // refuses a zone: it names an interface of this host
		if addr == nil || c.ipAllowed == nil || !c.ipAllowed(addr) {
			return dnsposture.Reply{}, ErrServerNotAllowed
		}
		server = net.JoinHostPort(addr.String(), c.authPort)
	}
	if err := c.limiter.Wait(ctx); err != nil {
		return dnsposture.Reply{}, dnsposture.ErrTimeout // no slot before the question's time is up
	}
	packed, err := newQuestion(q)
	if err != nil {
		return dnsposture.Reply{}, err
	}
	wait := min(firstTry, c.timeout)
	if d, ok := ctx.Deadline(); ok {
		wait = min(wait, time.Until(d)/2)
	}
	tryCtx, cancel := context.WithTimeout(ctx, wait)
	defer cancel()
	rep, err := c.askOnce(tryCtx, server, packed)
	if err == nil || errors.Is(err, dnsposture.ErrMalformed) || ctx.Err() != nil {
		return rep, err
	}
	ctx, cancel = context.WithTimeout(ctx, c.timeout)
	defer cancel()
	return c.askOnce(ctx, server, packed)
}

// askOnce sends the question and reads the response, over TCP when it does
// not fit in a datagram.
func (c *Client) askOnce(ctx context.Context, server string, q question) (dnsposture.Reply, error) {
	b, err := c.send(ctx, "udp", server, q)
	if err != nil {
		return dnsposture.Reply{}, err
	}
	rep, truncated, err := q.parse(b)
	if err != nil || !truncated {
		return rep, err
	}
	if b, err = c.send(ctx, "tcp", server, q); err != nil {
		return dnsposture.Reply{}, err
	}
	if rep, truncated, err = q.parse(b); err == nil && truncated {
		err = dnsposture.ErrMalformed
	}
	return rep, err
}

func (c *Client) send(ctx context.Context, network, server string, q question) ([]byte, error) {
	conn, err := c.dial(ctx, network, server)
	if err != nil {
		return nil, askErr(ctx, err)
	}
	defer func() { _ = conn.Close() }()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	if network == "tcp" {
		framed := binary.BigEndian.AppendUint16(nil, uint16(len(q.packed))) //nolint:gosec // one question is under 512 bytes
		if _, err := conn.Write(append(framed, q.packed...)); err != nil {
			return nil, askErr(ctx, err)
		}
		var size [2]byte
		if _, err := io.ReadFull(conn, size[:]); err != nil {
			return nil, askErr(ctx, err)
		}
		b := make([]byte, binary.BigEndian.Uint16(size[:]))
		if _, err := io.ReadFull(conn, b); err != nil {
			return nil, askErr(ctx, err)
		}
		if !q.answeredBy(b) {
			return nil, dnsposture.ErrMalformed
		}
		return b, nil
	}
	if _, err := conn.Write(q.packed); err != nil {
		return nil, askErr(ctx, err)
	}
	buf := make([]byte, 64<<10)
	for {
		n, err := conn.Read(buf)
		if err != nil {
			return nil, askErr(ctx, err)
		}
		if q.answeredBy(buf[:n]) { // else a late or forged datagram
			return buf[:n], nil
		}
	}
}

func askErr(ctx context.Context, err error) error {
	if ctx.Err() != nil || errors.Is(wrapNetErr(err), ErrTimeout) {
		return dnsposture.ErrTimeout
	}
	return wrapNetErr(err)
}
