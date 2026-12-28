package audits

import (
	"context"
	"encoding/binary"
	"io"
	"strconv"
	"strings"

	"scoutline/internal/types"
)

// smbV1 offers only the SMB 1 dialect "NT LM 0.12" and reads whether the
// server accepts it.
func smbV1(ctx context.Context, s *types.Service, env Env) []types.Finding {
	if s.Port != 445 || s.Fact("smb.dialect") == "" {
		return nil
	}
	c, err := dialService(ctx, s, env)
	if err != nil {
		return nil
	}
	defer c.Close()
	hdr := []byte{0xff, 'S', 'M', 'B', 0x72, 0, 0, 0, 0, 0x18, 0x01, 0xc8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xfe, 0, 0, 0, 0}
	dialects := []byte("\x02NT LM 0.12\x00")
	msg := append(hdr, 0, byte(len(dialects)), 0)
	msg = append(msg, dialects...)
	pkt := append([]byte{0, 0, byte(len(msg) >> 8), byte(len(msg))}, msg...)
	if _, err := c.Write(pkt); err != nil {
		return nil
	}
	h := make([]byte, 4)
	if _, err := io.ReadFull(c, h); err != nil || h[0] != 0 {
		return nil
	}
	resp := make([]byte, int(h[2])<<8|int(h[3]))
	if _, err := io.ReadFull(c, resp); err != nil || len(resp) < 37 {
		return nil
	}
	if string(resp[:4]) != "\xffSMB" || resp[4] != 0x72 || binary.LittleEndian.Uint32(resp[5:]) != 0 || resp[32] == 0 {
		return nil
	}
	if binary.LittleEndian.Uint16(resp[33:]) != 0 {
		return nil
	}
	return finding(types.SevMedium, 5.9, "the server accepted the SMB 1 dialect NT LM 0.12",
		"Turn SMB 1 off (PowerShell: Set-SmbServerConfiguration -EnableSMB1Protocol $false; Samba: server min protocol = SMB2). SMB 1 is the protocol of EternalBlue and WannaCry.")
}

// vncNoAuth reads the security types a VNC server offers and stops
// before choosing one.
func vncNoAuth(ctx context.Context, s *types.Service, env Env) []types.Finding {
	if !strings.HasPrefix(s.Banner, "RFB 00") {
		return nil
	}
	c, err := dialService(ctx, s, env)
	if err != nil {
		return nil
	}
	defer c.Close()
	ver := make([]byte, 12)
	if _, err := io.ReadFull(c, ver); err != nil || string(ver[:4]) != "RFB " {
		return nil
	}
	major, _ := strconv.Atoi(string(ver[4:7]))
	minor, _ := strconv.Atoi(string(ver[8:11]))
	if _, err := c.Write(ver); err != nil {
		return nil
	}
	none := false
	if major == 3 && minor < 7 {
		var t [4]byte
		if _, err := io.ReadFull(c, t[:]); err != nil {
			return nil
		}
		none = binary.BigEndian.Uint32(t[:]) == 1
	} else {
		var n [1]byte
		if _, err := io.ReadFull(c, n[:]); err != nil || n[0] == 0 {
			return nil
		}
		secTypes := make([]byte, n[0])
		if _, err := io.ReadFull(c, secTypes); err != nil {
			return nil
		}
		for _, t := range secTypes {
			none = none || t == 1
		}
	}
	if !none {
		return nil
	}
	return finding(types.SevCritical, 9.8, "the server offers the None security type",
		"Require a password (or better, put VNC behind SSH or a VPN); anyone who can reach this port can see and control the desktop.")
}

func rServices(_ context.Context, s *types.Service, _ Env) []types.Finding {
	if s.Protocol == "udp" || (s.Port != 512 && s.Port != 513 && s.Port != 514) || s.TLS != nil || strings.HasPrefix(s.Banner, "HTTP/") {
		return nil
	}
	name := map[int]string{512: "rexec", 513: "rlogin", 514: "rsh"}[s.Port]
	return finding(types.SevHigh, 7.5, name+" (TCP "+strconv.Itoa(s.Port)+") accepts connections",
		"Turn the r-services off and use SSH; they send passwords in clear text and trust host names that attackers can forge.")
}
