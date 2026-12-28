package probe

import (
	"encoding/binary"
	"fmt"
	"net"
	"strconv"
	"strings"

	"scoutline/internal/types"
)

func probeMemcached(c net.Conn, _ *types.Service) string {
	if _, err := c.Write([]byte("version\r\n")); err != nil {
		return ""
	}
	return clean(readSome(c, 256))
}

// probeRedis sends PING. Redis closes, without answering, connections
// that look like HTTP, so the generic GET request learns nothing.
func probeRedis(c net.Conn, _ *types.Service) string {
	if _, err := c.Write([]byte("PING\r\n")); err != nil {
		return ""
	}
	line := clean(readSome(c, 256))
	if strings.HasPrefix(line, "+PONG") || strings.HasPrefix(line, "-NOAUTH") || strings.HasPrefix(line, "-DENIED") {
		return "Redis " + line
	}
	return line
}

func probeZooKeeper(c net.Conn, _ *types.Service) string {
	// srvr is the one four-letter command ZooKeeper allows by default.
	if _, err := c.Write([]byte("srvr")); err != nil {
		return ""
	}
	return clean(readSome(c, 1024))
}

func probePostgres(c net.Conn, _ *types.Service) string {
	// SSLRequest: length 8, code 80877103. The server answers S or N.
	if _, err := c.Write([]byte{0, 0, 0, 8, 0x04, 0xd2, 0x16, 0x2f}); err != nil {
		return ""
	}
	b := readSome(c, 1)
	if len(b) == 1 && (b[0] == 'S' || b[0] == 'N') {
		return "PostgreSQL SSLRequest answer=" + string(b)
	}
	return ""
}

// probeMSSQL sends a TDS pre-login packet. SQL Server answers with its
// version before any login.
func probeMSSQL(c net.Conn, svc *types.Service) string {
	payload := []byte{
		0x00, 0x00, 0x0b, 0x00, 0x06,
		0x01, 0x00, 0x11, 0x00, 0x01,
		0xff,
		0, 0, 0, 0, 0, 0,
		0x02,
	}
	pkt := []byte{0x12, 0x01, 0, 0, 0, 0, 0x01, 0}
	binary.BigEndian.PutUint16(pkt[2:], uint16(8+len(payload)))
	if _, err := c.Write(append(pkt, payload...)); err != nil {
		return ""
	}
	head := readFull(c, 8)
	if head == nil || head[0] != 0x04 {
		return ""
	}
	body := readFull(c, int(binary.BigEndian.Uint16(head[2:]))-8)
	ver, enc, ok := parsePrelogin(body)
	if !ok {
		return ""
	}
	svc.SetFact("mssql.encryption", enc)
	return "MSSQL prelogin version=" + ver + " encryption=" + enc
}

func parsePrelogin(b []byte) (version, encryption string, ok bool) {
	for i := 0; i+5 <= len(b) && b[i] != 0xff; i += 5 {
		off, n := int(binary.BigEndian.Uint16(b[i+1:])), int(binary.BigEndian.Uint16(b[i+3:]))
		if off+n > len(b) {
			return "", "", false
		}
		v := b[off : off+n]
		switch b[i] {
		case 0x00:
			if n >= 4 {
				version = fmt.Sprintf("%d.%d.%d", v[0], v[1], binary.BigEndian.Uint16(v[2:]))
			}
		case 0x01:
			if n >= 1 {
				encryption = map[byte]string{0: "off", 1: "on", 2: "not-supported", 3: "required"}[v[0]]
			}
		}
	}
	return version, encryption, version != ""
}

// probeRDP sends an X.224 connection request asking for TLS without
// Network Level Authentication. The answer says whether the server allows
// that (no NLA) or insists on NLA.
func probeRDP(c net.Conn, svc *types.Service) string {
	req := []byte{0x03, 0x00, 0x00, 0x13, 0x0e, 0xe0, 0, 0, 0, 0, 0, 0x01, 0x00, 0x08, 0x00, 0x01, 0, 0, 0}
	if _, err := c.Write(req); err != nil {
		return ""
	}
	head := readFull(c, 4)
	if head == nil || head[0] != 0x03 {
		return ""
	}
	body := readFull(c, int(binary.BigEndian.Uint16(head[2:]))-4)
	line, nla := parseRDP(body)
	if line != "" && nla != "" {
		svc.SetFact("rdp.nla", nla)
	}
	return line
}

func parseRDP(b []byte) (line, nla string) {
	if len(b) < 7 || b[1]&0xf0 != 0xd0 {
		return "", ""
	}
	if len(b) < 15 {
		return "RDP negotiation legacy", "not-required"
	}
	neg := b[7:]
	v := binary.LittleEndian.Uint32(neg[4:8])
	switch neg[0] {
	case 0x02:
		return "RDP negotiation selected=" + strconv.Itoa(int(v)), "not-required"
	case 0x03:
		switch v {
		case 5:
			return "RDP negotiation failure=hybrid-required", "required"
		}
		return "RDP negotiation failure=" + strconv.Itoa(int(v)), ""
	}
	return "RDP negotiation unknown", ""
}

// probeAMQP sends the AMQP 0-9-1 protocol header. Brokers answer with
// Connection.Start, which names the product and version.
func probeAMQP(c net.Conn, _ *types.Service) string {
	if _, err := c.Write([]byte("AMQP\x00\x00\x09\x01")); err != nil {
		return ""
	}
	head := readFull(c, 7)
	if head == nil || head[0] != 1 {
		return ""
	}
	size := int(binary.BigEndian.Uint32(head[3:]))
	if size > 64<<10 {
		return ""
	}
	payload := readFull(c, size)
	props := parseAMQPStart(payload)
	if props == nil {
		return ""
	}
	return "AMQP product=" + strings.ReplaceAll(props["product"], " ", "_") + " version=" + props["version"]
}

func parseAMQPStart(p []byte) map[string]string {
	if len(p) < 10 || binary.BigEndian.Uint16(p) != 10 || binary.BigEndian.Uint16(p[2:]) != 10 {
		return nil
	}
	n := int(binary.BigEndian.Uint32(p[6:]))
	t := p[10:]
	if n > len(t) {
		return nil
	}
	t = t[:n]
	out := map[string]string{}
	for len(t) > 0 {
		kl := int(t[0])
		if 1+kl+1 > len(t) {
			break
		}
		key := string(t[1 : 1+kl])
		typ := t[1+kl]
		t = t[2+kl:]
		switch typ {
		case 'S':
			if len(t) < 4 {
				return out
			}
			vl := int(binary.BigEndian.Uint32(t))
			if 4+vl > len(t) {
				return out
			}
			out[key] = string(t[4 : 4+vl])
			t = t[4+vl:]
		case 'F':
			if len(t) < 4 {
				return out
			}
			vl := int(binary.BigEndian.Uint32(t))
			if 4+vl > len(t) {
				return out
			}
			t = t[4+vl:]
		case 't', 'b', 'B':
			if len(t) < 1 {
				return out
			}
			t = t[1:]
		case 'I', 'i':
			if len(t) < 4 {
				return out
			}
			t = t[4:]
		default:
			return out
		}
	}
	return out
}

// probeMQTT connects without a user name or password, as any client may,
// and reads whether the broker accepts anonymous clients.
func probeMQTT(c net.Conn, svc *types.Service) string {
	id := "scoutline-scan"
	vh := []byte{0, 4, 'M', 'Q', 'T', 'T', 4, 0x02, 0, 30}
	body := append(vh, byte(len(id)>>8), byte(len(id)))
	body = append(body, id...)
	if _, err := c.Write(append([]byte{0x10, byte(len(body))}, body...)); err != nil {
		return ""
	}
	b := readFull(c, 4)
	if b == nil || b[0] != 0x20 || b[1] != 0x02 {
		return ""
	}
	_, _ = c.Write([]byte{0xe0, 0x00})
	svc.SetFact("mqtt.connack", strconv.Itoa(int(b[3])))
	return "MQTT CONNACK return=" + strconv.Itoa(int(b[3]))
}

// probeX11 sends the X11 connection setup without credentials. The server
// answers whether it lets anyone connect.
func probeX11(c net.Conn, svc *types.Service) string {
	if _, err := c.Write([]byte{'l', 0, 11, 0, 0, 0, 0, 0, 0, 0, 0, 0}); err != nil {
		return ""
	}
	head := readFull(c, 8)
	if head == nil || head[0] > 2 || binary.LittleEndian.Uint16(head[2:]) != 11 {
		return ""
	}
	more := readFull(c, int(binary.LittleEndian.Uint16(head[6:]))*4)
	switch head[0] {
	case 1:
		svc.SetFact("x11.access", "open")
		vendor := ""
		if len(more) >= 32 {
			vl := int(binary.LittleEndian.Uint16(more[16:]))
			if 32+vl <= len(more) {
				vendor = string(more[32 : 32+vl])
			}
			svc.SetFact("x11.vendor", clean([]byte(vendor)))
			return fmt.Sprintf("X11 vendor=%s release=%d open", clean([]byte(vendor)), binary.LittleEndian.Uint32(more[0:]))
		}
		return "X11 open"
	default:
		svc.SetFact("x11.access", "refused")
		return "X11 refused"
	}
}
