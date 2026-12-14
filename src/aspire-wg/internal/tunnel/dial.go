package tunnel

import (
	"context"
	"net"
	"time"
)

// firstDialAttempt is how long a connection attempt is given before another is
// made. A round trip to anywhere is well within it.
const firstDialAttempt = 1500 * time.Millisecond

// retryDial makes attempts until one is answered or ctx is done, giving each
// twice as long as the one before. An attempt can go unanswered for good: the
// other end may still remember an earlier connection from the same source port,
// as after a restart. A new attempt uses another port.
func retryDial(ctx context.Context, first time.Duration, attempt func(context.Context) (net.Conn, error)) (net.Conn, error) {
	for wait := first; ; wait *= 2 {
		try, cancel := context.WithTimeout(ctx, wait)
		c, err := attempt(try)
		unanswered := err != nil && try.Err() != nil && ctx.Err() == nil
		cancel()
		if !unanswered {
			return c, err
		}
	}
}
