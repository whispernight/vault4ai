package vault

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net/url"
	"strings"
	"time"
)

const totpPeriod = 30

func NewTOTPSecret() []byte {
	b := make([]byte, 20)
	rand.Read(b)
	return b
}

func EncodeSecret(secret []byte) string {
	return base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(secret)
}

// OTPAuthURI is what the QR code contains.
func OTPAuthURI(secret []byte, account string) string {
	return fmt.Sprintf("otpauth://totp/%s?secret=%s&issuer=Vault4AI&algorithm=SHA1&digits=6&period=%d",
		url.PathEscape("Vault4AI:"+account), EncodeSecret(secret), totpPeriod)
}

// TOTPCode returns the RFC 6238 code for a time step.
func TOTPCode(secret []byte, step int64) string {
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], uint64(step))
	h := hmac.New(sha1.New, secret)
	h.Write(msg[:])
	sum := h.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	return fmt.Sprintf("%06d", (binary.BigEndian.Uint32(sum[off:off+4])&0x7fffffff)%1_000_000)
}

func Step(t time.Time) int64 { return t.Unix() / totpPeriod }

// MatchTOTP returns the time step a code belongs to, allowing one step of clock
// drift each way. Callers must refuse a step they have already accepted.
func MatchTOTP(secret []byte, code string, now time.Time) (int64, bool) {
	code = strings.Join(strings.Fields(code), "")
	found, ok := int64(0), false
	for _, d := range []int64{-1, 0, 1} {
		s := Step(now) + d
		if subtle.ConstantTimeCompare([]byte(TOTPCode(secret, s)), []byte(code)) == 1 {
			found, ok = s, true
		}
	}
	return found, ok
}

// NewRecoveryCodes returns codes to show once, and the hashes to store.
func NewRecoveryCodes(n int) (codes, hashes []string) {
	for range n {
		b := make([]byte, 10)
		rand.Read(b)
		s := strings.ToLower(EncodeSecret(b))
		c := s[:4] + "-" + s[4:8] + "-" + s[8:12] + "-" + s[12:]
		codes = append(codes, c)
		hashes = append(hashes, hashRecovery(c))
	}
	return
}

func hashRecovery(code string) string {
	code = strings.ToLower(strings.NewReplacer("-", "", " ", "").Replace(code))
	sum := sha256.Sum256([]byte(code))
	return hex.EncodeToString(sum[:])
}

// UseRecoveryCode removes a matching code. The caller saves the vault.
func (d *Data) UseRecoveryCode(code string) bool {
	h := hashRecovery(code)
	for i, stored := range d.RecoveryHashes {
		if subtle.ConstantTimeCompare([]byte(stored), []byte(h)) == 1 {
			d.RecoveryHashes = append(d.RecoveryHashes[:i:i], d.RecoveryHashes[i+1:]...)
			return true
		}
	}
	return false
}
