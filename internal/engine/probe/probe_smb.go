package probe

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net"
	"strings"
	"unicode/utf16"

	"scoutline/internal/engine/signatures"
	"scoutline/internal/types"
)

// probeSMB negotiates SMB 2 and starts an NTLM session setup, as every
// Windows client does before logging in. The server's NTLM challenge names
// its Windows version and computer name; Scoutline stops there and never
// answers the challenge.
func probeSMB(c net.Conn, svc *types.Service) string {
	if _, err := c.Write(netbios(smb2Header(0, 0, smb2NegotiateBody()))); err != nil {
		return ""
	}
	resp := readNetBIOS(c)
	dialect, signing, ok := parseSMB2Negotiate(resp)
	if !ok {
		return ""
	}
	svc.SetFact("smb.dialect", dialect)
	svc.SetFact("smb.signing", signing)
	line := "SMB dialect=" + dialect + " signing=" + signing
	if _, err := c.Write(netbios(smb2Header(1, 1, smb2SessionSetupBody(spnegoNTLM(ntlmNegotiate()))))); err != nil {
		return line
	}
	if info, ok := ParseNTLMChallenge(readNetBIOS(c)); ok {
		line += "\nNTLM " + info.String()
		if info.Major > 0 {
			svc.OS = signatures.WindowsName(info.Major, info.Minor, info.Build)
			svc.SetFact("windows.build", signatures.WindowsBuild(info.Major, info.Minor, info.Build))
		}
		if info.Computer != "" {
			svc.SetFact("netbios.name", info.Computer)
		}
		if info.Domain != "" {
			svc.SetFact("netbios.domain", info.Domain)
		}
	}
	return line
}

func netbios(b []byte) []byte {
	h := []byte{0, byte(len(b) >> 16), byte(len(b) >> 8), byte(len(b))}
	return append(h, b...)
}

func readNetBIOS(c net.Conn) []byte {
	h := readFull(c, 4)
	if h == nil || h[0] != 0 {
		return nil
	}
	return readFull(c, int(h[1])<<16|int(h[2])<<8|int(h[3]))
}

func smb2Header(cmd uint16, msgID uint64, body []byte) []byte {
	h := make([]byte, 64)
	copy(h, "\xfeSMB")
	binary.LittleEndian.PutUint16(h[4:], 64)
	binary.LittleEndian.PutUint16(h[12:], cmd)
	binary.LittleEndian.PutUint16(h[14:], 1)
	binary.LittleEndian.PutUint64(h[24:], msgID)
	return append(h, body...)
}

func smb2NegotiateBody() []byte {
	dialects := []uint16{0x0202, 0x0210, 0x0300, 0x0302}
	b := make([]byte, 36)
	binary.LittleEndian.PutUint16(b[0:], 36)
	binary.LittleEndian.PutUint16(b[2:], uint16(len(dialects)))
	binary.LittleEndian.PutUint16(b[4:], 1)
	copy(b[12:28], "scoutline-scanner-00")
	for _, d := range dialects {
		b = binary.LittleEndian.AppendUint16(b, d)
	}
	return b
}

func parseSMB2Negotiate(b []byte) (dialect, signing string, ok bool) {
	if len(b) < 64+8 || string(b[:4]) != "\xfeSMB" || binary.LittleEndian.Uint32(b[8:]) != 0 {
		return "", "", false
	}
	body := b[64:]
	if binary.LittleEndian.Uint16(body) != 65 {
		return "", "", false
	}
	mode := binary.LittleEndian.Uint16(body[2:])
	d := binary.LittleEndian.Uint16(body[4:])
	signing = "not-required"
	if mode&0x02 != 0 {
		signing = "required"
	}
	return fmt.Sprintf("%d.%d.%d", d>>8, (d>>4)&0xf, d&0xf), signing, true
}

func smb2SessionSetupBody(token []byte) []byte {
	b := make([]byte, 24)
	binary.LittleEndian.PutUint16(b[0:], 25)
	b[3] = 1
	binary.LittleEndian.PutUint16(b[12:], 64+24)
	binary.LittleEndian.PutUint16(b[14:], uint16(len(token)))
	return append(b, token...)
}

func ntlmNegotiate() []byte {
	b := []byte("NTLMSSP\x00")
	b = binary.LittleEndian.AppendUint32(b, 1)
	b = binary.LittleEndian.AppendUint32(b, 0x00000001|0x00000004|0x00000200|0x00008000|0x00080000|0x00800000|0x02000000|0x20000000|0x40000000|0x80000000)
	b = append(b, make([]byte, 16)...)
	return append(b, 6, 1, 0xb1, 0x1d, 0, 0, 0, 0x0f)
}

func spnegoNTLM(tok []byte) []byte {
	der := func(tag byte, b []byte) []byte { return append([]byte{tag, byte(len(b))}, b...) }
	ntlmOID := []byte{0x06, 0x0a, 0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x02, 0x0a}
	mech := der(0xa0, der(0x30, ntlmOID))
	token := der(0xa2, der(0x04, tok))
	init := der(0xa0, der(0x30, append(mech, token...)))
	spnego := []byte{0x06, 0x06, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x02}
	return der(0x60, append(spnego, init...))
}

// NTLMInfo is what an NTLM challenge tells about the server.
type NTLMInfo struct {
	Major, Minor, Build int
	Computer, Domain    string
	DNSComputer         string
	DNSDomain           string
}

func (i NTLMInfo) String() string {
	var b strings.Builder
	if i.Major > 0 {
		fmt.Fprintf(&b, "os=%d.%d.%d ", i.Major, i.Minor, i.Build)
	}
	for _, kv := range [][2]string{{"name", i.Computer}, {"domain", i.Domain}, {"dns_name", i.DNSComputer}, {"dns_domain", i.DNSDomain}} {
		if kv[1] != "" {
			b.WriteString(kv[0] + "=" + kv[1] + " ")
		}
	}
	return strings.TrimSpace(b.String())
}

// ParseNTLMChallenge finds an NTLM CHALLENGE message anywhere in b and
// reads its version and names.
func ParseNTLMChallenge(b []byte) (NTLMInfo, bool) {
	i := bytes.Index(b, []byte("NTLMSSP\x00\x02\x00\x00\x00"))
	if i < 0 {
		return NTLMInfo{}, false
	}
	m := b[i:]
	if len(m) < 56 {
		return NTLMInfo{}, false
	}
	var info NTLMInfo
	flags := binary.LittleEndian.Uint32(m[20:])
	if flags&0x02000000 != 0 {
		info.Major, info.Minor, info.Build = int(m[48]), int(m[49]), int(binary.LittleEndian.Uint16(m[50:]))
	}
	tl, to := int(binary.LittleEndian.Uint16(m[40:])), int(binary.LittleEndian.Uint32(m[44:]))
	if to >= 0 && tl >= 0 && to+tl <= len(m) {
		av := m[to : to+tl]
		for len(av) >= 4 {
			id, n := binary.LittleEndian.Uint16(av), int(binary.LittleEndian.Uint16(av[2:]))
			if id == 0 || 4+n > len(av) {
				break
			}
			v := utf16String(av[4 : 4+n])
			switch id {
			case 1:
				info.Computer = v
			case 2:
				info.Domain = v
			case 3:
				info.DNSComputer = v
			case 4:
				info.DNSDomain = v
			}
			av = av[4+n:]
		}
	}
	return info, true
}

func utf16String(b []byte) string {
	u := make([]uint16, len(b)/2)
	for i := range u {
		u[i] = binary.LittleEndian.Uint16(b[2*i:])
	}
	return clean([]byte(string(utf16.Decode(u))))
}
