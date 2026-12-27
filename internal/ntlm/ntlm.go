// Package ntlm is the client side of NTLMv2 sign-in with sealed messages, as
// Microsoft's MS-NLMP describes it. WinRM uses it for local accounts and, where
// Kerberos is not set up, for those of a domain.
//
// It refuses every older or weaker form that a server may ask for. NTLM never
// sends the password, but whoever answers in place of the server gets something
// to test guesses against, so a long password matters.
package ntlm

import (
	"bytes"
	"crypto/hmac"
	"crypto/md5"
	"crypto/rand"
	"crypto/rc4"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"strings"
	"time"
	"unicode/utf16"

	"golang.org/x/crypto/md4" //nolint:staticcheck // NTLM is defined with it
)

const (
	flagUnicode     = 0x00000001
	flagTarget      = 0x00000004
	flagSign        = 0x00000010
	flagSeal        = 0x00000020
	flagNTLM        = 0x00000200
	flagAlwaysSign  = 0x00008000
	flagExtended    = 0x00080000
	flagTargetInfo  = 0x00800000
	flagVersion     = 0x02000000
	flag128         = 0x20000000
	flagKeyExchange = 0x40000000
	flag56          = 0x80000000

	wanted   = flagUnicode | flagTarget | flagSign | flagSeal | flagNTLM | flagAlwaysSign | flagExtended | flagTargetInfo | flagVersion | flag128 | flagKeyExchange | flag56
	required = flagUnicode | flagSign | flagSeal | flagNTLM | flagExtended | flagTargetInfo | flag128 | flagKeyExchange
)

const signature = "NTLMSSP\x00"

// version says Windows 10 and NTLM revision 15, which is what servers expect.
var version = []byte{10, 0, 0x61, 0x4a, 0, 0, 0, 15}

var (
	errChallenge = errors.New("the server's sign-in message is not valid")
	// ErrWeak means the server wants a form of NTLM that is not safe.
	ErrWeak = errors.New("the server does not offer NTLMv2 with 128-bit encryption")
)

// Login is who signs in, and to what.
type Login struct {
	User, Domain, Password string
	// Target is the service, such as "HTTP/host".
	Target string
	// Binding is the hash that ties the sign-in to a TLS connection.
	Binding []byte
}

// Negotiate is the first message.
func Negotiate() []byte {
	b := []byte(signature)
	b = binary.LittleEndian.AppendUint32(b, 1)
	b = binary.LittleEndian.AppendUint32(b, wanted)
	b = append(b, make([]byte, 16)...)
	return append(b, version...)
}

// Authenticate answers the server's challenge and returns the session that the
// two sides then have. negotiate is the first message as it was sent.
func Authenticate(l Login, negotiate, challenge []byte) ([]byte, *Session, error) {
	var nonce [8]byte
	var key [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return nil, nil, err
	}
	if _, err := rand.Read(key[:]); err != nil {
		return nil, nil, err
	}
	return authenticate(l, negotiate, challenge, nonce[:], key[:], time.Now())
}

func authenticate(l Login, negotiate, challenge, nonce, key []byte, now time.Time) ([]byte, *Session, error) {
	flags, server, info, err := readChallenge(challenge)
	if err != nil {
		return nil, nil, err
	}
	stamp, hasStamp := info.get(avTimestamp)
	if !hasStamp || len(stamp) != 8 {
		stamp = binary.LittleEndian.AppendUint64(nil, uint64(now.UnixNano()/100+116444736000000000)) // #nosec G115
		hasStamp = false
	}
	if hasStamp {
		// Says that the message has a code that protects all three.
		info.set(avFlags, []byte{2, 0, 0, 0})
	}
	if len(l.Binding) == 16 {
		info.set(avBinding, l.Binding)
	}
	if l.Target != "" {
		info.set(avTarget, utf16le(l.Target))
	}

	hash := passwordKey(l)
	nt, base := response(hash, server, nonce, stamp, info.bytes())
	lm := make([]byte, 24)
	if !hasStamp {
		lm = append(mac(hash, server, nonce), nonce...)
	}
	sealedKey := make([]byte, 16)
	c, err := rc4.NewCipher(base)
	if err != nil {
		return nil, nil, err
	}
	c.XORKeyStream(sealedKey, key)

	const head = 88
	msg := append([]byte(signature), 3, 0, 0, 0)
	var body []byte
	for _, f := range [][]byte{lm, nt, utf16le(l.Domain), utf16le(l.User), nil, sealedKey} {
		if len(f) > 0xffff {
			return nil, nil, errors.New("a name or the server's sign-in message is too long")
		}
		msg = binary.LittleEndian.AppendUint16(msg, uint16(len(f))) // #nosec G115
		msg = binary.LittleEndian.AppendUint16(msg, uint16(len(f))) // #nosec G115
		msg = binary.LittleEndian.AppendUint32(msg, uint32(head+len(body)))
		body = append(body, f...)
	}
	msg = binary.LittleEndian.AppendUint32(msg, flags&wanted)
	msg = append(msg, version...)
	at := len(msg)
	msg = append(append(msg, make([]byte, 16)...), body...)
	if hasStamp {
		copy(msg[at:], mac(key, negotiate, challenge, msg))
	}
	return msg, newSession(key, false), nil
}

func passwordKey(l Login) []byte {
	h := md4.New()
	h.Write(utf16le(l.Password))
	return mac(h.Sum(nil), utf16le(strings.ToUpper(l.User)+l.Domain))
}

// response makes the NTLMv2 response and the key that comes from it.
func response(hash, server, nonce, stamp, info []byte) (nt, base []byte) {
	blob := append([]byte{1, 1, 0, 0, 0, 0, 0, 0}, stamp...)
	blob = append(append(blob, nonce...), 0, 0, 0, 0)
	blob = append(append(blob, info...), 0, 0, 0, 0)
	proof := mac(hash, server, blob)
	return append(proof, blob...), mac(hash, proof)
}

func mac(key []byte, parts ...[]byte) []byte {
	h := hmac.New(md5.New, key)
	for _, p := range parts {
		h.Write(p)
	}
	return h.Sum(nil)
}

func utf16le(s string) []byte {
	var b []byte
	for _, u := range utf16.Encode([]rune(s)) {
		b = binary.LittleEndian.AppendUint16(b, u)
	}
	return b
}

// What the server says about itself: numbered values.
const (
	avEnd       = 0
	avFlags     = 6
	avTimestamp = 7
	avTarget    = 9
	avBinding   = 10
)

type avPair struct {
	id    uint16
	value []byte
}
type avPairs []avPair

func (a avPairs) get(id uint16) ([]byte, bool) {
	for _, p := range a {
		if p.id == id {
			return p.value, true
		}
	}
	return nil, false
}

func (a *avPairs) set(id uint16, v []byte) {
	for i := range *a {
		if (*a)[i].id == id {
			(*a)[i].value = v
			return
		}
	}
	*a = append(*a, avPair{id, v})
}

func (a avPairs) bytes() []byte {
	var b []byte
	for _, p := range a {
		b = binary.LittleEndian.AppendUint16(b, p.id)
		b = binary.LittleEndian.AppendUint16(b, uint16(len(p.value))) // #nosec G115
		b = append(b, p.value...)
	}
	return append(b, 0, 0, 0, 0)
}

func readChallenge(b []byte) (flags uint32, server []byte, info avPairs, err error) {
	if len(b) < 48 || len(b) > 64<<10 || !bytes.HasPrefix(b, []byte(signature)) || binary.LittleEndian.Uint32(b[8:]) != 2 {
		return 0, nil, nil, errChallenge
	}
	flags = binary.LittleEndian.Uint32(b[20:])
	if flags&required != required {
		return 0, nil, nil, ErrWeak
	}
	n, at := int(binary.LittleEndian.Uint16(b[40:])), uint64(binary.LittleEndian.Uint32(b[44:]))
	if at+uint64(n) > uint64(len(b)) {
		return 0, nil, nil, errChallenge
	}
	for raw := b[at : at+uint64(n)]; ; {
		if len(raw) < 4 {
			return 0, nil, nil, errChallenge
		}
		id, size := binary.LittleEndian.Uint16(raw), int(binary.LittleEndian.Uint16(raw[2:]))
		if id == avEnd {
			return flags, b[24:32], info, nil
		}
		if len(raw) < 4+size {
			return 0, nil, nil, errChallenge
		}
		info = append(info, avPair{id, raw[4 : 4+size]})
		raw = raw[4+size:]
	}
}

// Session seals and opens messages. Both sides must see every message once and
// in order.
type Session struct{ out, in half }

type half struct {
	sign []byte
	seal *rc4.Cipher
	n    uint32
}

func newSession(key []byte, server bool) *Session {
	side := func(from, to string) half {
		k := func(what string) []byte {
			s := md5.Sum(append(append([]byte{}, key...), "session key to "+from+"-to-"+to+" "+what+" key magic constant\x00"...))
			return s[:]
		}
		c, _ := rc4.NewCipher(k("sealing")) // only fails for other lengths
		return half{sign: k("signing"), seal: c}
	}
	s := &Session{out: side("client", "server"), in: side("server", "client")}
	if server {
		s.out, s.in = s.in, s.out
	}
	return s
}

// SignatureSize is the length of the signature of a sealed message.
const SignatureSize = 16

// Seal encrypts a message and signs it.
func (s *Session) Seal(plain []byte) (sig, sealed []byte) {
	sealed = make([]byte, len(plain))
	s.out.seal.XORKeyStream(sealed, plain)
	return s.out.signature(plain), sealed
}

var errSeal = errors.New("a message from the server was changed on the way, or is out of order")

// Open decrypts a message and checks its signature.
func (s *Session) Open(sig, sealed []byte) ([]byte, error) {
	plain := make([]byte, len(sealed))
	s.in.seal.XORKeyStream(plain, sealed)
	if subtle.ConstantTimeCompare(sig, s.in.signature(plain)) != 1 {
		return nil, errSeal
	}
	return plain, nil
}

func (h *half) signature(plain []byte) []byte {
	n := binary.LittleEndian.AppendUint32(nil, h.n)
	h.n++
	sum := mac(h.sign, n, plain)[:8]
	h.seal.XORKeyStream(sum, sum)
	return append(append([]byte{1, 0, 0, 0}, sum...), n...)
}

// ServerSession is the other side of a session, for tests that stand in for a
// server. It checks the password as a server does.
func ServerSession(l Login, challenge, authenticate []byte) (*Session, error) {
	_, server, _, err := readChallenge(challenge)
	if err != nil {
		return nil, err
	}
	field := func(at int) []byte {
		if len(authenticate) < 88 {
			return nil
		}
		n, off := uint64(binary.LittleEndian.Uint16(authenticate[at:])), uint64(binary.LittleEndian.Uint32(authenticate[at+4:]))
		if off+n > uint64(len(authenticate)) {
			return nil
		}
		return authenticate[off : off+n]
	}
	nt, sealedKey := field(20), field(52)
	if len(nt) < 16 || len(sealedKey) != 16 || !bytes.Equal(field(36), utf16le(l.User)) {
		return nil, errors.New("not a valid answer")
	}
	hash := passwordKey(l)
	if !hmac.Equal(nt[:16], mac(hash, server, nt[16:])) {
		return nil, errors.New("wrong password")
	}
	c, err := rc4.NewCipher(mac(hash, nt[:16]))
	if err != nil {
		return nil, err
	}
	key := make([]byte, 16)
	c.XORKeyStream(key, sealedKey)
	return newSession(key, true), nil
}
