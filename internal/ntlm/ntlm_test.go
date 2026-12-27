package ntlm

import (
	"bytes"
	"crypto/rc4"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"testing"
	"time"
)

func unhex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

var example = Login{User: "User", Domain: "Domain", Password: "Password"}

// The values are those of the NTLMv2 example in MS-NLMP, section 4.2.4.
func TestPublishedExample(t *testing.T) {
	is := func(what string, got []byte, want string) {
		t.Helper()
		if hex.EncodeToString(got) != want {
			t.Errorf("%s: %x, want %s", what, got, want)
		}
	}
	hash := passwordKey(example)
	is("NTOWFv2", hash, "0c868a403bfd7a93a3001ef22ef02e3f")
	server, nonce := unhex("0123456789abcdef"), bytes.Repeat([]byte{0xaa}, 8)
	info := avPairs{{2, utf16le("Domain")}, {1, utf16le("Server")}}
	nt, base := response(hash, server, nonce, make([]byte, 8), info.bytes())
	is("NTProofStr", nt[:16], "68cd0ab851e51c96aabc927bebef6a1c")
	is("SessionBaseKey", base, "8de40ccadbc14a82f15cb0ad0de95ca3")
	is("LMv2", mac(hash, server, nonce), "86c35097ac9cec102554764a57cccc19")
	key := bytes.Repeat([]byte{0x55}, 16)
	sealed := make([]byte, 16)
	c, _ := rc4.NewCipher(base)
	c.XORKeyStream(sealed, key)
	is("EncryptedRandomSessionKey", sealed, "c5dad2544fc9799094ce1ce90bc9d03e")
	s := newSession(key, false)
	is("ClientSigningKey", s.out.sign, "4788dc861b4782f35d43fd98fe1a2d39")
	sig, data := s.Seal(utf16le("Plaintext"))
	is("sealed", data, "54e50165bf1936dc996020c1811b0f06fb5f")
	is("signature", sig, "010000007fb38ec5c55d497600000000")
}

func challengeFor(flags uint32, info avPairs) []byte {
	b := append([]byte(signature), 2, 0, 0, 0)
	b = append(b, make([]byte, 8)...)
	b = binary.LittleEndian.AppendUint32(b, flags)
	b = append(b, 1, 2, 3, 4, 5, 6, 7, 8)
	b = append(b, make([]byte, 8)...)
	raw := info.bytes()
	b = binary.LittleEndian.AppendUint16(b, uint16(len(raw)))
	b = binary.LittleEndian.AppendUint16(b, uint16(len(raw)))
	b = binary.LittleEndian.AppendUint32(b, 48)
	return append(b, raw...)
}

func TestSignInAndSealedMessages(t *testing.T) {
	for _, info := range []avPairs{{{2, utf16le("D")}}, {{2, utf16le("D")}, {avTimestamp, make([]byte, 8)}}} {
		l := Login{User: "ève", Domain: "PC", Password: "pässword", Target: "HTTP/pc", Binding: make([]byte, 16)}
		ch := challengeFor(wanted, info)
		msg, client, err := Authenticate(l, Negotiate(), ch)
		if err != nil {
			t.Fatal(err)
		}
		server, err := ServerSession(l, ch, msg)
		if err != nil {
			t.Fatal(err)
		}
		for i := range 3 {
			text := bytes.Repeat([]byte("x"), i*100)
			sig, data := client.Seal(text)
			if got, err := server.Open(sig, data); err != nil || !bytes.Equal(got, text) {
				t.Fatalf("message %d to the server: %v", i, err)
			}
			sig, data = server.Seal(text)
			if got, err := client.Open(sig, data); err != nil || !bytes.Equal(got, text) {
				t.Fatalf("message %d to the client: %v", i, err)
			}
		}
		sig, data := server.Seal([]byte("yes"))
		data[0] ^= 1
		if _, err := client.Open(sig, data); err == nil {
			t.Error("a changed message was accepted")
		}
		bad := l
		bad.Password = "x"
		if _, err := ServerSession(bad, ch, msg); err == nil {
			t.Error("a wrong password was accepted")
		}
	}
}

func TestWeakServersAreRefused(t *testing.T) {
	for _, off := range []uint32{flagExtended, flag128, flagKeyExchange, flagSeal, flagTargetInfo} {
		if _, _, err := Authenticate(example, Negotiate(), challengeFor(wanted&^off, nil)); !errors.Is(err, ErrWeak) {
			t.Errorf("without %#x: %v", off, err)
		}
	}
}

func FuzzChallenge(f *testing.F) {
	f.Add(challengeFor(wanted, avPairs{{2, utf16le("D")}, {avTimestamp, make([]byte, 8)}}))
	f.Fuzz(func(_ *testing.T, b []byte) {
		_, _, _ = authenticate(example, Negotiate(), b, make([]byte, 8), make([]byte, 16), time.Unix(0, 0))
	})
}
