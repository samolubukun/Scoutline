package probe

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"io"
	"math"
	"net"
	"time"

	"scoutline/internal/types"
)

// A protocol probe speaks first to a service that waits for its client,
// using the protocol's own opening message, and describes the answer as a
// line of text that signature rules read. Every probe is an opening
// handshake only: none logs in, writes or runs anything, and each closes
// the connection after the server's first answer.
type protocolProbe func(c net.Conn, svc *types.Service) string

var portProbes = map[int]protocolProbe{
	445:   probeSMB,
	1433:  probeMSSQL,
	1883:  probeMQTT,
	2181:  probeZooKeeper,
	3389:  probeRDP,
	5432:  probePostgres,
	5672:  probeAMQP,
	6379:  probeRedis,
	6000:  probeX11,
	6001:  probeX11,
	11211: probeMemcached,
	27017: probeMongo,
	27018: probeMongo,
}

func readSome(c net.Conn, max int) []byte {
	buf := make([]byte, max)
	n, _ := io.ReadAtLeast(c, buf, 1)
	return buf[:n]
}

// readFull reads exactly n bytes, or returns nil.
func readFull(c net.Conn, n int) []byte {
	if n <= 0 || n > 1<<20 {
		return nil
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(c, buf); err != nil {
		return nil
	}
	return buf
}

func keyInfo(c *x509.Certificate) (string, int) {
	switch k := c.PublicKey.(type) {
	case *rsa.PublicKey:
		return "RSA", k.N.BitLen()
	case *ecdsa.PublicKey:
		return "ECDSA", k.Curve.Params().BitSize
	case ed25519.PublicKey:
		return "Ed25519", 256
	}
	return "", 0
}

// verifyChain checks the server's chain against the system's roots, for
// name when the operator gave one.
func verifyChain(chain []*x509.Certificate, name string) error {
	inter := x509.NewCertPool()
	for _, c := range chain[1:] {
		inter.AddCert(c)
	}
	_, err := chain[0].Verify(x509.VerifyOptions{DNSName: name, Intermediates: inter, CurrentTime: time.Now()})
	return err
}

func float64FromBits(b uint64) float64 { return math.Float64frombits(b) }
