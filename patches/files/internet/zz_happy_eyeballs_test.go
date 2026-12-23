package internet

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"testing"
	"testing/synctest"
	"time"

	"github.com/xtls/xray-core/common/log"
	"github.com/xtls/xray-core/common/net"
)

type testRaceDialer struct {
	SystemDialer
	dial func(context.Context, net.Destination) (net.Conn, error)
}

func (d testRaceDialer) Dial(ctx context.Context, _ net.Address, dst net.Destination, _ *SocketConfig) (net.Conn, error) {
	return d.dial(ctx, dst)
}

type raceConn struct {
	net.Conn
	closed bool
}

func (c *raceConn) Close() error { c.closed = true; return nil }

type raceTestLogger struct{}

func (raceTestLogger) Handle(log.Message) {}

func TestRaceDial(t *testing.T) {
	// Isolate the process-wide dialer and logger from unrelated network tests.
	if os.Getenv("XRAY_RACE_DIAL_CHILD") != "1" {
		cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestRaceDial$", "-test.timeout=30s")
		cmd.Env = append(os.Environ(), "XRAY_RACE_DIAL_CHILD=1")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("dial tests: %v\n%s", err, out)
		}
		return
	}
	log.RegisterHandler(raceTestLogger{})
	t.Run("FastWinner", testRaceDialFastWinner)
	t.Run("Budget", testRaceDialBudget)
}

func testRaceDialFastWinner(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		original := effectiveSystemDialer
		defer func() { effectiveSystemDialer = original }()
		winner, loser := &raceConn{}, &raceConn{}
		ips := []net.IP{net.ParseIP("192.0.2.1"), net.ParseIP("192.0.2.2")}
		effectiveSystemDialer = testRaceDialer{dial: func(ctx context.Context, dst net.Destination) (net.Conn, error) {
			if dst.Address.IP().Equal(ips[0]) {
				<-ctx.Done()
				time.Sleep(time.Second)
				return loser, nil
			}
			return winner, nil
		}}
		start := time.Now()
		conn, err := TcpRaceDial(t.Context(), nil, ips, 443, &SocketConfig{}, "example.test")
		if err != nil || conn != winner || time.Since(start) != 120*time.Millisecond {
			t.Fatalf("winner delayed: %s %v", time.Since(start), err)
		}
		time.Sleep(2 * time.Second)
		synctest.Wait()
		if !loser.closed || winner.closed {
			t.Fatal("incorrect connection closed")
		}
	})
}

func testRaceDialBudget(t *testing.T) {
	for _, tc := range []struct {
		name  string
		opts  *SocketConfig
		limit int
		delay time.Duration
	}{
		{"default", &SocketConfig{}, 4, 120 * time.Millisecond},
		{"explicit", &SocketConfig{HappyEyeballs: &HappyEyeballsConfig{TryDelayMs: 30, MaxConcurrentTry: 2}}, 2, 30 * time.Millisecond},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				original := effectiveSystemDialer
				defer func() { effectiveSystemDialer = original }()
				calls := make(chan time.Time, 6)
				effectiveSystemDialer = testRaceDialer{dial: func(ctx context.Context, _ net.Destination) (net.Conn, error) {
					calls <- time.Now()
					<-ctx.Done()
					return nil, ctx.Err()
				}}
				var ips []net.IP
				for i := 1; i <= 6; i++ {
					ips = append(ips, net.IP{192, 0, 2, byte(i)})
				}
				start := time.Now()
				ctx, cancel := context.WithTimeout(t.Context(), time.Second)
				defer cancel()
				_, err := TcpRaceDial(ctx, nil, ips, 443, tc.opts, "example.test")
				synctest.Wait()
				if !errors.Is(err, context.DeadlineExceeded) || len(calls) != tc.limit {
					t.Fatalf("dial budget: %v, %d calls", err, len(calls))
				}
				for i := range tc.limit {
					if (<-calls).Sub(start) != time.Duration(i)*tc.delay {
						t.Fatal("unexpected dial interval")
					}
				}
			})
		})
	}
}
