package broker

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// A device is another computer that may talk to this vault over the network. The
// list sits outside the encrypted file, because devices connect while the vault
// is still locked. It only holds hashes of random 256-bit tokens.
type device struct {
	ID       string    `json:"id"`
	Name     string    `json:"name"`
	Hash     string    `json:"token_hash,omitempty"`
	Created  time.Time `json:"created"`
	LastSeen time.Time `json:"last_seen"`
}

const pairLife = 10 * time.Minute

func hashToken(t string) string {
	s := sha256.Sum256([]byte(t))
	return hex.EncodeToString(s[:])
}

func writeJSON(path string, v any) error {
	raw, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return writeFile(path, raw)
}

func writeFile(path string, raw []byte) error {
	tmp := path + ".new"
	os.Remove(tmp)
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func (b *Broker) devicesPath() string { return filepath.Join(b.home, "devices.json") }
func (b *Broker) uiKeyPath() string   { return filepath.Join(b.home, "page.key") }

func (b *Broker) loadDevices() error {
	raw, err := os.ReadFile(b.devicesPath())
	if errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	return json.Unmarshal(raw, &b.devices)
}

// keepUIKey makes the page's address last across restarts, so it can be bookmarked.
func (b *Broker) keepUIKey() error {
	if raw, err := os.ReadFile(b.uiKeyPath()); err == nil && len(raw) == 32 {
		b.uiToken = string(raw)
		return nil
	}
	return writeFile(b.uiKeyPath(), []byte(b.uiToken))
}

// deviceFor finds the device that a request's bearer token belongs to. Hold b.mu.
func (b *Broker) deviceFor(r *http.Request) *device {
	tok, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok || tok == "" {
		return nil
	}
	h := hashToken(tok)
	for _, d := range b.devices {
		if sameToken(d.Hash, h) {
			if b.now().Sub(d.LastSeen) > time.Hour {
				d.LastSeen = b.now()
				writeJSON(b.devicesPath(), b.devices)
			}
			return d
		}
	}
	return nil
}

// pair swaps a one-time code, made by a signed-in person, for a device token.
func (b *Broker) pair(code, name string) (string, error) {
	h := hashToken(code)
	for k, t := range b.pairing {
		if sameToken(k, h) && b.now().Before(t) {
			delete(b.pairing, k)
			name = strings.TrimSpace(name)
			if name == "" {
				name = "device"
			}
			token := randomID() + randomID()
			b.devices = append(b.devices, &device{ID: randomID(), Name: name[:min(len(name), 60)], Hash: hashToken(token), Created: b.now(), LastSeen: b.now()})
			if err := writeJSON(b.devicesPath(), b.devices); err != nil {
				b.devices = b.devices[:len(b.devices)-1]
				return "", err
			}
			b.audit(entry{Action: "device paired", Detail: name})
			return token, nil
		}
	}
	return "", fail(403, "That pairing code is not valid any more. Make a new one on the Devices tab.")
}

// removeDevice cuts a device off. It also changes the page's key, which that device knew.
func (b *Broker) removeDevice(id string) error {
	for i, d := range b.devices {
		if d.ID != id {
			continue
		}
		rest := append(b.devices[:i:i], b.devices[i+1:]...)
		if err := writeJSON(b.devicesPath(), rest); err != nil {
			return err
		}
		b.devices = rest
		for k, g := range b.grants {
			if g.device == id {
				delete(b.grants, k)
			}
		}
		for k, r := range b.requests {
			if r.call.device == id {
				delete(b.requests, k)
			}
		}
		key := randomID()
		if err := writeFile(b.uiKeyPath(), []byte(key)); err != nil {
			return err
		}
		b.uiToken = key
		b.audit(entry{Action: "device removed", Detail: d.Name})
		b.notify()
		return nil
	}
	return fail(404, "no such device")
}

// ServerOptions turns on access from other machines.
type ServerOptions struct {
	Listen      string // for example 0.0.0.0:8443; empty = this machine only
	PublicURL   string // the address other machines use
	Cert, Key   string // PEM files; empty = make a self-signed certificate
	BehindProxy bool   // plain HTTP, because a reverse proxy adds HTTPS
}

// tlsConfig loads or makes the certificate. The fingerprint is only set for a
// self-signed one, which clients pin when they pair.
func (o ServerOptions) tlsConfig(home string, pub *url.URL) (*tls.Config, string, error) {
	if o.Cert != "" || o.Key != "" {
		// Reread the files when they change, so renewals need no restart (and no unlock).
		load := func() (*tls.Certificate, error) {
			c, err := tls.LoadX509KeyPair(o.Cert, o.Key)
			return &c, err
		}
		if _, err := load(); err != nil {
			return nil, "", err
		}
		return &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return load() }}, "", nil
	}
	cp, kp := filepath.Join(home, "tls.crt"), filepath.Join(home, "tls.key")
	c, err := tls.LoadX509KeyPair(cp, kp)
	if err != nil {
		if err := selfSigned(cp, kp, pub.Hostname()); err != nil {
			return nil, "", err
		}
		if c, err = tls.LoadX509KeyPair(cp, kp); err != nil {
			return nil, "", err
		}
	}
	sum := sha256.Sum256(c.Certificate[0])
	return &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{c}}, hex.EncodeToString(sum[:]), nil
}

func selfSigned(certPath, keyPath, host string) error {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	if err != nil {
		return err
	}
	t := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: "Vault4AI"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().AddDate(10, 0, 0),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, BasicConstraintsValid: true}
	if ip := net.ParseIP(host); ip != nil {
		t.IPAddresses = []net.IP{ip}
	} else {
		t.DNSNames = []string{host}
	}
	der, err := x509.CreateCertificate(rand.Reader, t, t, &key.PublicKey, key)
	if err != nil {
		return err
	}
	kb, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return err
	}
	if err := writeFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kb})); err != nil {
		return err
	}
	return writeFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}
