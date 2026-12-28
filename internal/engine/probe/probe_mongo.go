package probe

import (
	"bytes"
	"encoding/binary"
	"net"

	"scoutline/internal/types"
)

// probeMongo asks buildInfo, which MongoDB answers before any login.
func probeMongo(c net.Conn, _ *types.Service) string {
	doc := bsonDoc(bsonInt("buildInfo", 1), bsonString("$db", "admin"))
	reply, ok := mongoCommand(c, doc)
	if !ok {
		return ""
	}
	if v := bsonLookupString(reply, "version"); v != "" {
		return "MongoDB buildInfo version=" + v
	}
	return "MongoDB"
}

// MongoCommand sends one OP_MSG command and returns the reply document.
// Audits use it for read-only commands.
func MongoCommand(c net.Conn, doc []byte) ([]byte, bool) { return mongoCommand(c, doc) }

func mongoCommand(c net.Conn, doc []byte) ([]byte, bool) {
	msg := make([]byte, 16+4+1)
	binary.LittleEndian.PutUint32(msg[4:], 1)
	binary.LittleEndian.PutUint32(msg[12:], 2013)
	msg = append(msg, doc...)
	binary.LittleEndian.PutUint32(msg[0:], uint32(len(msg)))
	if _, err := c.Write(msg); err != nil {
		return nil, false
	}
	head := readFull(c, 16)
	if head == nil || binary.LittleEndian.Uint32(head[12:]) != 2013 {
		return nil, false
	}
	n := int(binary.LittleEndian.Uint32(head[0:])) - 16
	body := readFull(c, n)
	if len(body) < 5+5 || body[4] != 0 {
		return nil, false
	}
	return body[5:], true
}

func bsonDoc(elems ...[]byte) []byte {
	b := []byte{0, 0, 0, 0}
	for _, e := range elems {
		b = append(b, e...)
	}
	b = append(b, 0)
	binary.LittleEndian.PutUint32(b, uint32(len(b)))
	return b
}

func bsonInt(k string, v int32) []byte {
	b := append([]byte{0x10}, k...)
	b = append(b, 0)
	return binary.LittleEndian.AppendUint32(b, uint32(v))
}

func bsonString(k, v string) []byte {
	b := append([]byte{0x02}, k...)
	b = append(b, 0)
	b = binary.LittleEndian.AppendUint32(b, uint32(len(v)+1))
	b = append(b, v...)
	return append(b, 0)
}

// BSONCommand builds {cmd: 1, $db: db}.
func BSONCommand(cmd, db string) []byte { return bsonDoc(bsonInt(cmd, 1), bsonString("$db", db)) }

func bsonWalk(doc []byte, f func(typ byte, key string, val []byte)) {
	if len(doc) < 5 {
		return
	}
	n := int(binary.LittleEndian.Uint32(doc))
	if n > len(doc) || n < 5 {
		return
	}
	b := doc[4 : n-1]
	for len(b) > 0 {
		typ := b[0]
		end := bytes.IndexByte(b[1:], 0)
		if end < 0 {
			return
		}
		key := string(b[1 : 1+end])
		b = b[2+end:]
		size := -1
		switch typ {
		case 0x01, 0x09, 0x11, 0x12:
			size = 8
		case 0x02, 0x0d, 0x0e:
			if len(b) >= 4 {
				size = 4 + int(binary.LittleEndian.Uint32(b))
			}
		case 0x03, 0x04:
			if len(b) >= 4 {
				size = int(binary.LittleEndian.Uint32(b))
			}
		case 0x05:
			if len(b) >= 4 {
				size = 5 + int(binary.LittleEndian.Uint32(b))
			}
		case 0x07:
			size = 12
		case 0x08:
			size = 1
		case 0x0a, 0x06, 0xff, 0x7f:
			size = 0
		case 0x10:
			size = 4
		case 0x13:
			size = 16
		}
		if size < 0 || size > len(b) {
			return
		}
		f(typ, key, b[:size])
		b = b[size:]
	}
}

func bsonLookupString(doc []byte, key string) string {
	out := ""
	bsonWalk(doc, func(typ byte, k string, v []byte) {
		if k == key && typ == 0x02 && len(v) > 5 {
			out = clean(v[4 : len(v)-1])
		}
	})
	return out
}

// BSONNumber reads a top-level number (double, int32 or int64).
func BSONNumber(doc []byte, key string) (float64, bool) {
	var out float64
	ok := false
	bsonWalk(doc, func(typ byte, k string, v []byte) {
		if k != key {
			return
		}
		switch typ {
		case 0x01:
			out, ok = float64FromBits(binary.LittleEndian.Uint64(v)), true
		case 0x10:
			out, ok = float64(int32(binary.LittleEndian.Uint32(v))), true
		case 0x12:
			out, ok = float64(int64(binary.LittleEndian.Uint64(v))), true
		}
	})
	return out, ok
}
