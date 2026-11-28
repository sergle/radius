package radius

import (
	"errors"
	"strings"
	"testing"
)

// Templates return the error of a value they can't add, and add nothing for it.
func TestTemplateAddErrors(t *testing.T) {
	const secret = "secret"
	builtin := GetDefaultDictionary()
	ext := loadExtTestDict(t)
	vsa := loadNewAVPTestDict(t)
	request := func() *Packet { return Request(AccessRequest, secret) }
	handBuiltReply := func() *Packet { return &Packet{Code: AccessAccept, Secret: secret} }

	tests := []struct {
		name   string
		tmpl   func() (AVPTemplate, error)
		packet func() *Packet
		value  string
		want   error
	}{
		{"bad IP", func() (AVPTemplate, error) { return builtin.GetTemplate("NAS-IP-Address") }, request, "10.0.0", ErrInvalidValue},
		{"unknown VALUE name", func() (AVPTemplate, error) { return builtin.GetTemplate("Service-Type") }, request, "garbage", ErrInvalidValue},
		{"integer out of range", func() (AVPTemplate, error) { return builtin.GetTemplate("NAS-Port") }, request, "4294967296", ErrInvalidValue},
		{"long password", func() (AVPTemplate, error) { return builtin.GetTemplate("User-Password") }, request, strings.Repeat("x", maxPasswordLen+1), ErrInvalidValue},
		{"password in hand-built reply", func() (AVPTemplate, error) { return builtin.GetTemplate("User-Password") }, handBuiltReply, "pw", ErrNoRequestAuthenticator},
		{"tunnel password in request", func() (AVPTemplate, error) { return builtin.GetTemplate("Tunnel-Password:1") }, request, "pw", ErrTunnelPasswordInRequest},
		{"tunnel password in hand-built reply", func() (AVPTemplate, error) { return builtin.GetTemplate("Tunnel-Password:1") }, handBuiltReply, "pw", ErrNoRequestAuthenticator},
		{"empty extended", func() (AVPTemplate, error) { return ext.GetTemplate("Long-Text") }, request, "", ErrInvalidValue},
		{"bad VSA value", func() (AVPTemplate, error) { return vsa.getVSATemplate("NewAVPVendor", "NewAVP-Int") }, request, "garbage", ErrInvalidValue},
		{"VLAN not a number", func() (AVPTemplate, error) { return &vlanTemplate{}, nil }, request, "abc", ErrInvalidValue},
		{"VLAN 0", func() (AVPTemplate, error) { return &vlanTemplate{}, nil }, request, "0", ErrInvalidValue},
		{"VLAN 4095", func() (AVPTemplate, error) { return &vlanTemplate{}, nil }, request, "4095", ErrInvalidValue},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			tmpl, err := tc.tmpl()
			if err != nil {
				t.Fatal(err)
			}
			p := tc.packet()
			auth := p.Authenticator
			if err := tmpl.Add(p, tc.value); !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
			if len(p.AVPs) != 0 || len(p.RawAVPs) != 0 || p.Authenticator != auth {
				t.Errorf("packet changed on error: %+v", p)
			}
		})
	}
}

func TestRequestTemplateFillErrors(t *testing.T) {
	rt, err := GetDefaultDictionary().CreateRequestTemplate(AccessRequest, "User-Name", "NAS-Port", "Reply-Message")
	if err != nil {
		t.Fatal(err)
	}

	t.Run("stops at the first error", func(t *testing.T) {
		p := Request(AccessRequest, "secret")
		err := rt.Fill(p, "bob", "garbage", "hello")
		if !errors.Is(err, ErrInvalidValue) || !strings.Contains(err.Error(), "value 1") {
			t.Fatalf("err = %v, want ErrInvalidValue for value 1", err)
		}
		if len(p.AVPs) != 1 || p.AVPs[0].Type != AttrUserName {
			t.Errorf("AVPs = %+v, want only User-Name", p.AVPs)
		}
	})

	t.Run("too many values", func(t *testing.T) {
		p := Request(AccessRequest, "secret")
		if err := rt.Fill(p, "bob", "1", "hello", "extra"); !errors.Is(err, ErrInvalidValue) {
			t.Fatalf("err = %v, want ErrInvalidValue", err)
		}
		if len(p.AVPs) != 0 {
			t.Errorf("AVPs = %+v, want none", p.AVPs)
		}
	})

	t.Run("fewer values", func(t *testing.T) {
		p := Request(AccessRequest, "secret")
		if err := rt.Fill(p, "bob"); err != nil {
			t.Fatal(err)
		}
		if len(p.AVPs) != 1 {
			t.Errorf("AVPs = %+v, want User-Name", p.AVPs)
		}
	})

	t.Run("CreateRequest", func(t *testing.T) {
		client := NewRadClient("127.0.0.1:1812", "secret")
		if req, err := rt.CreateRequest(client, "bob", "garbage"); !errors.Is(err, ErrInvalidValue) || req != nil {
			t.Fatalf("CreateRequest = %v, %v; want nil, ErrInvalidValue", req, err)
		}
		req, err := rt.CreateRequest(client, "bob", "1")
		if err != nil || req.GetUsername() != "bob" {
			t.Fatalf("CreateRequest = %v, %v", req, err)
		}
	})
}
