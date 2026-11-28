package radius

import (
	"context"
	"log/slog"
	"sync/atomic"
	"testing"
	"time"
)

func TestServerHandlerTimeoutDeadline(t *testing.T) {
	for _, tc := range []struct {
		name    string
		timeout time.Duration // <= 0: none
		set     bool
	}{
		{"default", DefaultHandlerTimeout, false},
		{"custom", time.Minute, true},
		{"none", 0, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctxs := make(chan context.Context, 1)
			srv := NewServer("127.0.0.1:0", "secret", HandlerFunc(func(ctx context.Context, request *Packet) *Packet {
				ctxs <- ctx
				return request.ReplyAccept()
			}))
			if tc.set {
				if err := srv.SetHandlerTimeout(tc.timeout); err != nil {
					t.Fatal(err)
				}
			}
			addr, _ := startTestServer(t, srv)
			start := time.Now()
			if _, err := exchangeRaw(t, addr, rawAccessRequest(1), time.Second); err != nil {
				t.Fatal(err)
			}
			deadline, ok := (<-ctxs).Deadline()
			if tc.timeout <= 0 {
				if ok {
					t.Fatalf("deadline %v, want none", deadline)
				}
				return
			}
			if !ok {
				t.Fatal("no deadline")
			}
			if d := deadline.Sub(start); d < tc.timeout-time.Second || d > tc.timeout+time.Second {
				t.Errorf("deadline in %v, want about %v", d, tc.timeout)
			}
		})
	}
}

// A handler that waits on ctx frees its slot at the deadline, and its reply is still sent.
func TestServerHandlerTimeoutFreesSlot(t *testing.T) {
	const timeout = 100 * time.Millisecond
	rec := useRecordLogger(t)
	srv := NewServer("127.0.0.1:0", "secret", HandlerFunc(func(ctx context.Context, request *Packet) *Packet {
		if request.GetUsername() == "slow" {
			<-ctx.Done()
			return request.ReplyReject()
		}
		return request.ReplyAccept()
	}))
	if err := srv.SetMaxConcurrent(1); err != nil {
		t.Fatal(err)
	}
	if err := srv.SetHandlerTimeout(timeout); err != nil {
		t.Fatal(err)
	}
	addr, _ := startTestServer(t, srv)

	slow := rawAccessRequest(1, AVP{Type: AttrUserName, Value: []byte("slow")})
	reply, err := exchangeRaw(t, addr, slow, 10*timeout)
	if err != nil {
		t.Fatalf("no reply after the deadline: %v", err)
	}
	if PacketCode(reply[0]) != AccessReject {
		t.Errorf("reply code %v, want Access-Reject", PacketCode(reply[0]))
	}
	if _, err := exchangeRaw(t, addr, rawAccessRequest(2), 10*timeout); err != nil {
		t.Fatalf("slot not freed: %v", err)
	}
	if n := rec.count(slog.LevelWarn, "handler exceeded timeout"); n != 1 {
		t.Errorf("got %d timeout warnings, want 1:\n%s", n, rec.all())
	}
}

// Stop cancels handlers without logging a timeout.
func TestServerStopNoTimeoutWarning(t *testing.T) {
	rec := useRecordLogger(t)
	started := make(chan struct{})
	srv := NewServer("127.0.0.1:0", "secret", HandlerFunc(func(ctx context.Context, request *Packet) *Packet {
		close(started)
		<-ctx.Done()
		return nil
	}))
	addr, _ := startTestServer(t, srv)
	sendRaw(t, addr, rawAccessRequest(1))
	<-started
	srv.Stop()
	if n := rec.count(slog.LevelWarn, "handler exceeded timeout"); n != 0 {
		t.Errorf("got %d timeout warnings after Stop:\n%s", n, rec.all())
	}
}

func TestServerSetHandlerTimeoutAfterServe(t *testing.T) {
	started := make(chan struct{}, 1)
	release := make(chan struct{})
	var returned atomic.Int32
	srv := NewServer("127.0.0.1:0", "secret", blockingHandler(started, release, &returned))
	defer close(release)
	addr, _ := startTestServer(t, srv)

	// a running handler proves Serve has started
	sendRaw(t, addr, rawAccessRequest(1))
	<-started
	if err := srv.SetHandlerTimeout(time.Second); err == nil {
		t.Fatal("SetHandlerTimeout after Serve succeeded, want error")
	}
}
