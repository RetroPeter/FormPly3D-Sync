// Package tlsutil loads or creates the server certificate and computes the
// fingerprint clients pin when a self-signed certificate is used.
package tlsutil

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"
)

// Holder serves a certificate that can be replaced while the server runs: connections opened
// after Set get the new one.
type Holder struct {
	c atomic.Pointer[tls.Certificate]
}

// NewHolder starts with cert.
func NewHolder(cert tls.Certificate) *Holder {
	h := &Holder{}
	h.Set(cert)
	return h
}

// Set replaces the certificate.
func (h *Holder) Set(cert tls.Certificate) { h.c.Store(&cert) }

// Config is ServerConfig for the holder's current certificate.
func (h *Holder) Config() *tls.Config {
	c := ServerConfig(tls.Certificate{})
	c.Certificates = nil
	c.GetCertificate = func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return h.c.Load(), nil }
	return c
}

// Rotate replaces the self-signed certificate in dir with one on a NEW key, so its fingerprint
// changes and every app has to confirm it again. For a suspected leak of the key.
func Rotate(dir string, hosts []string) (tls.Certificate, error) {
	certFile, keyFile := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	if err := generateKey(certFile, keyFile, hosts, true); err != nil {
		return tls.Certificate{}, err
	}
	return tls.LoadX509KeyPair(certFile, keyFile)
}

// ServerConfig returns a hardened TLS configuration for the certificate.
func ServerConfig(cert tls.Certificate) *tls.Config {
	return &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
		CipherSuites: []uint16{ // TLS 1.2 only; TLS 1.3 suites are always secure
			tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
			tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
			tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
		},
		NextProtos: []string{"h2", "http/1.1"},
	}
}

// LoadOrCreate loads certFile/keyFile. If both are empty it uses (and on first
// start creates) a self-signed certificate in dir for the given host names / IPs.
func LoadOrCreate(certFile, keyFile, dir string, hosts []string) (tls.Certificate, bool, error) {
	if certFile != "" || keyFile != "" {
		c, err := tls.LoadX509KeyPair(certFile, keyFile)
		return c, false, err
	}
	certFile, keyFile = filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	if c, err := tls.LoadX509KeyPair(certFile, keyFile); err == nil {
		if leaf, err := x509.ParseCertificate(c.Certificate[0]); err == nil && time.Until(leaf.NotAfter) > 30*24*time.Hour && coversHosts(leaf, hosts) {
			return c, true, nil
		}
	}
	if err := generate(certFile, keyFile, hosts); err != nil {
		return tls.Certificate{}, true, err
	}
	c, err := tls.LoadX509KeyPair(certFile, keyFile)
	return c, true, err
}

func coversHosts(c *x509.Certificate, hosts []string) bool {
	for _, h := range hosts {
		h = strings.TrimSpace(h)
		if h == "" {
			continue
		}
		if ip := net.ParseIP(h); ip != nil {
			found := false
			for _, x := range c.IPAddresses {
				if x.Equal(ip) {
					found = true
				}
			}
			if !found {
				return false
			}
		} else if c.VerifyHostname(h) != nil {
			return false
		}
	}
	return true
}

// LoadExisting reads the self-signed certificate in dir without creating one.
func LoadExisting(certFile, keyFile, dir string) (tls.Certificate, error) {
	if certFile == "" && keyFile == "" {
		certFile, keyFile = filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	}
	return tls.LoadX509KeyPair(certFile, keyFile)
}

// existingKey returns the ECDSA key in keyFile, so a renewed certificate keeps
// the same public key and the pin stored in the apps stays valid.
func existingKey(keyFile string) *ecdsa.PrivateKey {
	b, err := os.ReadFile(keyFile)
	if err != nil {
		return nil
	}
	blk, _ := pem.Decode(b)
	if blk == nil {
		return nil
	}
	k, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
	if err != nil {
		return nil
	}
	ek, _ := k.(*ecdsa.PrivateKey)
	return ek
}

func generate(certFile, keyFile string, hosts []string) error {
	return generateKey(certFile, keyFile, hosts, false)
}

// generateKey writes a self-signed certificate; it keeps the existing key unless fresh is set.
func generateKey(certFile, keyFile string, hosts []string, fresh bool) error {
	var key *ecdsa.PrivateKey
	if !fresh {
		key = existingKey(keyFile)
	}
	if key == nil {
		var err error
		if key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader); err != nil {
			return err
		}
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return err
	}
	tpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "Formply Sync", Organization: []string{"Formply"}},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(825 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	all := append([]string{"localhost", "127.0.0.1", "::1"}, hosts...)
	seen := map[string]bool{}
	for _, h := range all {
		h = strings.TrimSpace(h)
		if h == "" || seen[h] {
			continue
		}
		seen[h] = true
		if ip := net.ParseIP(h); ip != nil {
			tpl.IPAddresses = append(tpl.IPAddresses, ip)
		} else {
			tpl.DNSNames = append(tpl.DNSNames, h)
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		return err
	}
	kb, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(certFile), 0o700); err != nil {
		return err
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kb})
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if err := writeAtomic(keyFile+".new", keyPEM, 0o600); err != nil {
		return err
	}
	if err := writeAtomic(certFile+".new", certPEM, 0o644); err != nil {
		return err
	}
	if err := os.Rename(keyFile+".new", keyFile); err != nil {
		return err
	}
	return os.Rename(certFile+".new", certFile)
}

func writeAtomic(path string, data []byte, mode os.FileMode) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// Fingerprint returns "sha256:<hex>" of the certificate's public key (SPKI).
// Pinning the key rather than the whole certificate survives renewals that
// keep the key.
func Fingerprint(cert tls.Certificate) (string, error) {
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		return "", err
	}
	return SPKIFingerprint(leaf), nil
}

// SPKIFingerprint computes the pin of a certificate.
func SPKIFingerprint(c *x509.Certificate) string {
	sum := sha256.Sum256(c.RawSubjectPublicKeyInfo)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// PinnedClientConfig returns a client TLS config that accepts exactly the
// server key with the given pin (for self-signed servers). An empty pin uses
// normal certificate verification.
func PinnedClientConfig(pin string) (*tls.Config, error) {
	if pin == "" {
		return &tls.Config{MinVersion: tls.VersionTLS12}, nil
	}
	pin = strings.ToLower(strings.TrimSpace(pin))
	if !strings.HasPrefix(pin, "sha256:") || len(pin) != len("sha256:")+64 {
		return nil, fmt.Errorf("pin must look like sha256:<64 hex digits>")
	}
	return &tls.Config{
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: true, // replaced by the pin check below
		VerifyConnection: func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return fmt.Errorf("no server certificate")
			}
			if got := SPKIFingerprint(cs.PeerCertificates[0]); got != pin {
				return fmt.Errorf("server key %s does not match the pinned %s", got, pin)
			}
			return nil
		},
	}, nil
}
