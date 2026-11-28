package radius

import (
	"context"
	"log"
	"sync/atomic"
	"testing"
	"time"
)

func TestServerSurvivesMalformedPacketAndPanickingHandler(t *testing.T) {
	secret := "shared-secret"
	dict := GetDefaultDictionary()

	handler := HandlerFunc(func(ctx context.Context, request *Packet) *Packet {
		if request.GetUsername() == "panic" {
			panic("handler bug")
		}
		// Log the request like examples/server does.
		request.EachAVP(func(a AVP) bool {
			log.Printf("AVP: %s", dict.DecodeAVPValue(request, a))
			return true
		})
		log.Print(request.String())
		reply := request.Reply()
		reply.Code = AccessAccept
		return reply
	})

	addr, _ := startTestServer(t, NewServer("127.0.0.1:0", secret, handler))

	client := NewRadClient(addr, secret)
	client.SetTimeout(500 * time.Millisecond)

	sendValid := func(t *testing.T) {
		t.Helper()
		req := client.NewAccessRequest()
		req.AddAVP(AVP{Type: AttrUserName, Value: []byte("testuser")})
		reply, err := client.Send(req)
		if err != nil {
			t.Fatalf("valid request after bad one failed: %v", err)
		}
		if reply.Code != AccessAccept {
			t.Fatalf("got %v, want Access-Accept", reply.Code)
		}
	}

	t.Run("malformed attributes", func(t *testing.T) {
		req := client.NewAccessRequest()
		req.AddAVP(AVP{Type: AttrUserName, Value: []byte("testuser")})
		req.AddAVP(AVP{Type: AttrSessionTimeout, Value: []byte{1}})
		req.AddAVP(AVP{Type: AttrNASPort, Value: []byte{0, 1}})
		req.AddAVP(AVP{Type: AttrVendorSpecific, Value: []byte{0, 0}})
		reply, err := client.Send(req)
		if err != nil {
			t.Fatalf("malformed request got no reply: %v", err)
		}
		if reply.Code != AccessAccept {
			t.Fatalf("got %v, want Access-Accept", reply.Code)
		}
		sendValid(t)
	})

	t.Run("panicking handler", func(t *testing.T) {
		req := client.NewAccessRequest()
		req.AddAVP(AVP{Type: AttrUserName, Value: []byte("panic")})
		if _, err := client.Send(req); err == nil {
			t.Fatal("expected no reply when handler panics")
		}
		sendValid(t)
	})
}

// A malformed attribute length must not hide the attributes after it from the server's checks.
func TestServerDropsInvalidAttributeLength(t *testing.T) {
	const secret = "secret"
	var calls atomic.Int32
	handler := HandlerFunc(func(ctx context.Context, request *Packet) *Packet {
		calls.Add(1)
		reply := request.Reply()
		reply.Code = AccessAccept
		return reply
	})
	addr, _ := startTestServer(t, NewServer("127.0.0.1:0", secret, handler))

	userName := []byte{byte(AttrUserName), 5, 'b', 'o', 'b'}
	eap := []byte{byte(AttrEAPMessage), 6, 2, 1, 0, 4}
	malformed := map[string][]byte{
		// hides the EAP-Message, so its Message-Authenticator isn't required
		"zero length hides EAP": append(append(append([]byte{}, userName...), byte(AttrClass), 0), eap...),
		"trailing byte":         append(append([]byte{}, userName...), byte(AttrClass)),
	}
	for name, attrs := range malformed {
		t.Run(name, func(t *testing.T) {
			if _, err := exchangeRaw(t, addr, rawPacket(AccessRequest, secret, nil, attrs), 300*time.Millisecond); err == nil {
				t.Fatal("got a reply, want the request dropped")
			}
		})
	}
	if n := calls.Load(); n != 0 {
		t.Fatalf("handler called %d times for malformed requests", n)
	}
	if _, err := exchangeRaw(t, addr, rawPacket(AccessRequest, secret, nil, userName), time.Second); err != nil {
		t.Fatalf("valid request: %v", err)
	}
}
