package radius

import (
	"errors"
	"strings"
	"testing"
)

// freeradiusFlagsDict mimics FreeRADIUS dictionary lines with a flags column.
const freeradiusFlagsDict = `
ATTRIBUTE	User-Name		1	string
ATTRIBUTE	User-Password		2	string	encrypt=1
ATTRIBUTE	Tunnel-Type		64	integer	has_tag
ATTRIBUTE	Tunnel-Password		69	string	has_tag,encrypt=2
ATTRIBUTE	Class			25	octets	concat
ATTRIBUTE	Unknown-Flagged		240	string	no-such-flag,array
ATTRIBUTE	Test-Secret		241	string	encrypt=1
VENDOR		Ascend		529
BEGIN-VENDOR	Ascend
ATTRIBUTE	Ascend-Send-Secret	214	string	encrypt=3
ATTRIBUTE	Ascend-Data-Filter	242	abinary
ATTRIBUTE	Ascend-Secret		215	string	encrypt=1
END-VENDOR	Ascend
`

// useFreeRADIUSFlagsDict swaps the default dictionary for the test's duration.
func useFreeRADIUSFlagsDict(t *testing.T) *Dictionary {
	t.Helper()
	d := NewDictionary()
	if err := d.loadReader("freeradius_flags", strings.NewReader(freeradiusFlagsDict)); err != nil {
		t.Fatalf("loadReader: %v", err)
	}
	old := GetDefaultDictionary()
	SetDefaultDictionary(d)
	t.Cleanup(func() { SetDefaultDictionary(old) })
	return d
}

func TestFreeRADIUSUserPasswordEncrypt1(t *testing.T) {
	d := useFreeRADIUSFlagsDict(t)
	const secret, password = "s3cr3t", "hunter2-correct-horse"

	req := Request(AccessRequest, secret)
	req.AddAVP(AVP{Type: AttrUserName, Value: []byte("bob")})
	req.AddPassword(password)
	buf, err := req.Encode()
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}
	p, err := DecodeRequest(secret, buf)
	if err != nil {
		t.Fatalf("DecodeRequest: %v", err)
	}

	if got := p.GetPassword(); got != password {
		t.Errorf("GetPassword = %q, want %q", got, password)
	}
	avp := p.GetAVP(AttrUserPassword)
	if avp == nil {
		t.Fatal("User-Password missing")
	}
	if got := avp.Decode(p); got != password {
		t.Errorf("AVP.Decode = %#v, want %q", got, password)
	}
	if got := d.DecodeAVPValue(p, *avp); got != password {
		t.Errorf("DecodeAVPValue = %q, want %q", got, password)
	}
}

func TestFreeRADIUSVSAEncrypt1(t *testing.T) {
	d := useFreeRADIUSFlagsDict(t)
	if got := d.GetVSAAttributeType(d.GetVendorID("Ascend"), "Ascend-Secret"); got != "password" {
		t.Errorf("Ascend-Secret type = %q, want password", got)
	}
}

func TestFreeRADIUSOtherEncryptNotPlaintext(t *testing.T) {
	d := useFreeRADIUSFlagsDict(t)
	cipher := []byte{0x80, 0x01, 0xde, 0xad, 0xbe, 0xef}

	// a malformed encrypt=2 (Tunnel-Password) value must not decode its ciphertext as a string.
	avp := AVP{Type: AttrTunnelPassword, Value: cipher}
	if got := avp.Decode(nil); got != "" {
		t.Errorf("Tunnel-Password Decode = %#v, want empty", got)
	}
	if got := d.DecodeAVPValue(nil, avp); got != avpBinary.String(nil, avp) {
		t.Errorf("Tunnel-Password DecodeAVPValue = %q, want binary form", got)
	}

	// encrypt=3 (Ascend-Send-Secret) likewise.
	if got := d.GetVSAAttributeType(d.GetVendorID("Ascend"), "Ascend-Send-Secret"); got != "octets" {
		t.Errorf("Ascend-Send-Secret type = %q, want octets", got)
	}
}

func TestFreeRADIUSFlagsParsed(t *testing.T) {
	d := useFreeRADIUSFlagsDict(t)

	cases := []struct {
		name, wantType string
		wantTag        bool
	}{
		{"User-Name", "string", false},
		{"User-Password", "password", false},
		{"Tunnel-Type", "tagged-integer", true},
		{"Tunnel-Password", "tunnel-password", true},
		{"Class", "octets", false},
		{"Unknown-Flagged", "string", false},
	}
	for _, c := range cases {
		if got := d.GetAttributeType(c.name); got != c.wantType {
			t.Errorf("%s type = %q, want %q", c.name, got, c.wantType)
		}
		if got := d.attrFlags[c.name].hasTag; got != c.wantTag {
			t.Errorf("%s hasTag = %v, want %v", c.name, got, c.wantTag)
		}
	}
	if !d.HasVSAAttribute(d.GetVendorID("Ascend"), "Ascend-Data-Filter") {
		t.Error("Ascend-Data-Filter not loaded")
	}
}

func TestBuiltinPasswordTypes(t *testing.T) {
	d := NewDictionary()
	if err := d.LoadBuiltin(); err != nil {
		t.Fatal(err)
	}
	if got := d.GetAttributeType("User-Password"); got != "password" {
		t.Errorf("User-Password type = %q, want password", got)
	}
	if got := d.GetAttributeType("Tunnel-Password"); got != "tunnel-password" {
		t.Errorf("Tunnel-Password type = %q, want tunnel-password", got)
	}
}

// Encrypted attributes can't be encoded without a packet: they must not go out as plaintext.
func TestParseEncryptedAttributeFails(t *testing.T) {
	d := useFreeRADIUSFlagsDict(t)

	for _, name := range []string{"User-Password", "Test-Secret"} {
		if _, err := d.ParseAVP(name, "hunter2"); !errors.Is(err, ErrEncryptedAttribute) {
			t.Errorf("ParseAVP(%s): err = %v, want ErrEncryptedAttribute", name, err)
		}
		if avp := d.NewAVP(name, "hunter2"); avp.Type != 0 || avp.Value != nil {
			t.Errorf("NewAVP(%s) = %v, want zero AVP", name, avp)
		}
	}
	// a parsed encrypted VSA is encrypted by Packet.AddVSA and not encoded alone
	vsa, err := d.ParseVSA("Ascend", "Ascend-Secret", "hunter2")
	if err != nil {
		t.Fatalf("ParseVSA: %v", err)
	}
	if avp := vsa.ToAVP(); avp.Type != 0 || avp.Value != nil {
		t.Errorf("ToAVP = %v, want zero AVP", avp)
	}
}

// Templates encrypt every encrypt=1 attribute, not only User-Password.
func TestTemplateEncryptsEncrypt1Attributes(t *testing.T) {
	const secret = "testing123"
	const plain = "hunter2-correct-horse"
	d := useFreeRADIUSFlagsDict(t)

	rt, err := d.CreateRequestTemplate(AccessRequest, "User-Password", "Test-Secret")
	if err != nil {
		t.Fatalf("CreateRequestTemplate: %v", err)
	}
	if err := rt.AddVSAAttribute(d, "Ascend", "Ascend-Secret"); err != nil {
		t.Fatalf("AddVSAAttribute: %v", err)
	}
	p := Request(AccessRequest, secret)
	rt.Fill(p, plain, plain, plain)

	values := map[string][]byte{}
	if a := p.GetAVP(AttrUserPassword); a != nil {
		values["User-Password"] = a.Value
	}
	if a := p.GetAVP(AttributeType(241)); a != nil {
		values["Test-Secret"] = a.Value
	}
	if a := p.GetAVP(AttrVendorSpecific); a != nil {
		values["Ascend-Secret"] = ToVSA(*a).Value
	}
	for _, name := range []string{"User-Password", "Test-Secret", "Ascend-Secret"} {
		v, ok := values[name]
		if !ok {
			t.Errorf("%s missing", name)
			continue
		}
		if string(v) == plain {
			t.Errorf("%s sent as plaintext", name)
		}
		if got := avpPassword.Value(p, AVP{Value: v}); got != plain {
			t.Errorf("%s decrypts to %q, want %q", name, got, plain)
		}
	}
}

// Templates hide encrypt=1 attributes of hand-built packets with the authenticator Encode sends.
func TestTemplateEncrypt1HandBuilt(t *testing.T) {
	const secret = "testing123"
	const plain = "hunter2"
	d := useFreeRADIUSFlagsDict(t)

	rt, err := d.CreateRequestTemplate(AccessRequest, "Test-Secret")
	if err != nil {
		t.Fatalf("CreateRequestTemplate: %v", err)
	}
	p := &Packet{Code: AccessRequest, Secret: secret}
	rt.Fill(p, plain)
	b, err := p.Encode()
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}
	got, err := DecodeRequest(secret, b)
	if err != nil {
		t.Fatalf("DecodeRequest: %v", err)
	}
	if a := got.GetAVP(AttributeType(241)); a == nil || a.Decode(got) != plain {
		t.Errorf("Test-Secret = %v, want %q", a, plain)
	}

	// a hand-built reply has no request authenticator: an error, p unchanged
	reply := &Packet{Code: AccessAccept, Secret: secret}
	if err := rt.Fill(reply, plain); !errors.Is(err, ErrNoRequestAuthenticator) {
		t.Errorf("err = %v, want ErrNoRequestAuthenticator", err)
	}
	if len(reply.AVPs) != 0 || reply.Authenticator != zeroAuthenticator {
		t.Errorf("reply = %+v, want no AVPs and zero authenticator", reply)
	}

	// over 128 bytes is an error
	p = &Packet{Code: AccessRequest, Secret: secret}
	if err := rt.Fill(p, strings.Repeat("x", maxPasswordLen+1)); !errors.Is(err, ErrInvalidValue) {
		t.Errorf("err = %v, want ErrInvalidValue", err)
	}
	if len(p.AVPs) != 0 {
		t.Errorf("long value added AVPs: %+v", p.AVPs)
	}
}

// An encrypt=1 attribute in a reply is hidden with the Request Authenticator.
func TestDecodeReplyEncrypt1Attribute(t *testing.T) {
	const secret = "testing123"
	const plain = "reply-secret"
	d := useFreeRADIUSFlagsDict(t)

	req := Request(AccessRequest, secret)
	rt, err := d.CreateRequestTemplate(AccessAccept, "Test-Secret")
	if err != nil {
		t.Fatalf("CreateRequestTemplate: %v", err)
	}
	reply := req.ReplyAccept()
	rt.Fill(reply, plain)
	b, err := reply.Encode()
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}

	for _, tc := range []struct {
		name   string
		decode func(string, []byte, []byte) (*Packet, error)
	}{
		{"normal", DecodeReply},
		{"pooled", DecodeReplyPooled},
		{"lazy", DecodeReplyLazy},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, err := tc.decode(secret, append([]byte(nil), b...), req.Authenticator[:])
			if err != nil {
				t.Fatalf("decode: %v", err)
			}
			a := p.GetAVP(AttributeType(241))
			if a == nil {
				t.Fatal("Test-Secret missing")
			}
			if got := a.Decode(p); got != plain {
				t.Errorf("Decode = %q, want %q", got, plain)
			}
			if got := d.DecodeAVPValue(p, *a); got != plain {
				t.Errorf("DecodeAVPValue = %q, want %q", got, plain)
			}
		})
	}
}

// The error hints at a helper only where one builds the attribute.
func TestEncryptedAttributeHint(t *testing.T) {
	d := loadTLVDict(t, freeradiusFlagsDict+"VENDOR WiMAX 24757 format=1,1,c\nBEGIN-VENDOR WiMAX\nATTRIBUTE WiMAX-MSK 5 octets encrypt=2\nEND-VENDOR WiMAX\n")
	check := func(what string, err error, hint string) {
		t.Helper()
		if !errors.Is(err, ErrEncryptedAttribute) {
			t.Errorf("%s: err = %v, want ErrEncryptedAttribute", what, err)
			return
		}
		if hint == "" && strings.Contains(err.Error(), "use ") || hint != "" && !strings.Contains(err.Error(), "use "+hint+" ") && !strings.HasSuffix(err.Error(), "use "+hint) {
			t.Errorf("%s: err = %q, want hint %q", what, err, hint)
		}
	}
	_, err := d.ParseAVP("User-Password", "x")
	check("User-Password", err, "AddPassword")
	_, err = d.ParseAVP("Tunnel-Password", "x")
	check("Tunnel-Password", err, "AddTunnelPassword")
	_, err = d.ParseAVP("Test-Secret", "x")
	check("Test-Secret", err, "")
	// parsed encrypted VSAs are encrypted by Packet.AddVSA, not encoded alone
	for _, name := range [][2]string{{"Ascend", "Ascend-Secret"}, {"WiMAX", "WiMAX-MSK"}} {
		vsa, err := d.ParseVSA(name[0], name[1], "x")
		if err != nil {
			t.Fatalf("ParseVSA %s: %v", name[1], err)
		}
		check(name[1], vsa.encodable(), "Packet.AddVSA")
	}
}
