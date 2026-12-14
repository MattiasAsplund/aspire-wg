package tunnel

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"
)

// A connection attempt can go unanswered for good: the other end may still
// remember an earlier connection from the same source port. A new attempt uses
// another port.
func TestAnUnansweredDialIsTriedAgain(t *testing.T) {
	want, other := net.Pipe()
	defer want.Close()
	defer other.Close()
	var attempts []time.Duration
	got, err := retryDial(context.Background(), 10*time.Millisecond, func(ctx context.Context) (net.Conn, error) {
		deadline, _ := ctx.Deadline()
		attempts = append(attempts, time.Until(deadline))
		if len(attempts) < 3 {
			<-ctx.Done()
			return nil, ctx.Err()
		}
		return want, nil
	})
	if err != nil || got != want || len(attempts) != 3 {
		t.Fatalf("%v %v after %d attempts", got, err, len(attempts))
	}
	// Each attempt is given longer, for a slow path.
	if attempts[1] <= attempts[0] || attempts[2] <= attempts[1] {
		t.Errorf("attempts were given %v", attempts)
	}
}

func TestAnAnsweredDialIsNotTriedAgain(t *testing.T) {
	refused := errors.New("connection refused")
	n := 0
	_, err := retryDial(context.Background(), time.Minute, func(context.Context) (net.Conn, error) {
		n++
		return nil, refused
	})
	if !errors.Is(err, refused) || n != 1 {
		t.Fatalf("%v after %d attempts", err, n)
	}
}

func TestDialingStopsWithItsContext(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	_, err := retryDial(ctx, 10*time.Millisecond, func(ctx context.Context) (net.Conn, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal(err)
	}
}
