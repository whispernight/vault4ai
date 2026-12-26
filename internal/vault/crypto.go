// Package vault holds the encrypted store, the data model and the access rules.
package vault

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/chacha20poly1305"
)

// MinPassphrase is the shortest passphrase accepted. The passphrase is the only
// thing protecting a stolen vault file, because a 2FA code cannot encrypt.
const MinPassphrase = 12

var (
	ErrWrongPassphrase = errors.New("wrong passphrase, or the vault file was changed")
	ErrExists          = errors.New("a vault already exists here")
)

type kdfParams struct {
	Name    string `json:"name"`
	Salt    []byte `json:"salt"`
	Time    uint32 `json:"time"`
	Memory  uint32 `json:"memory_kib"`
	Threads uint8  `json:"threads"`
}

type fileFormat struct {
	Version int       `json:"version"`
	KDF     kdfParams `json:"kdf"`
	Cipher  string    `json:"cipher"`
	Nonce   []byte    `json:"nonce"`
	Data    []byte    `json:"data"`
}

// header is authenticated along with the data, so its fields cannot be altered.
func (f *fileFormat) header() []byte {
	b, _ := json.Marshal(struct {
		V int
		K kdfParams
		C string
	}{f.Version, f.KDF, f.Cipher})
	return b
}

func (k kdfParams) derive(passphrase string) ([]byte, error) {
	// Bounds stop a tampered file from exhausting memory or weakening the hash.
	if k.Name != "argon2id" || len(k.Salt) < 16 || k.Time < 1 || k.Time > 20 ||
		k.Memory < 19*1024 || k.Memory > 2*1024*1024 || k.Threads < 1 || k.Threads > 16 {
		return nil, errors.New("the vault file has unsupported key settings")
	}
	return argon2.IDKey([]byte(passphrase), k.Salt, k.Time, k.Memory, k.Threads, chacha20poly1305.KeySize), nil
}

// Vault is an unlocked vault. It is not safe for concurrent use.
type Vault struct {
	Data Data
	path string
	key  []byte
	kdf  kdfParams
}

func Exists(path string) bool {
	_, err := os.Lstat(path)
	return !errors.Is(err, os.ErrNotExist)
}

func newKDF() kdfParams {
	k := kdfParams{Name: "argon2id", Salt: make([]byte, 16), Time: 3, Memory: 128 * 1024, Threads: 4}
	rand.Read(k.Salt)
	return k
}

func Create(path, passphrase string, data Data) (*Vault, error) {
	if Exists(path) {
		return nil, ErrExists
	}
	v := &Vault{Data: data, path: path}
	if err := v.SetPassphrase(passphrase); err != nil {
		return nil, err
	}
	return v, nil
}

func Open(path, passphrase string) (*Vault, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var f fileFormat
	if err := json.Unmarshal(raw, &f); err != nil {
		return nil, fmt.Errorf("the vault file is damaged: %w", err)
	}
	if f.Version != 1 || f.Cipher != "xchacha20poly1305" || len(f.Nonce) != chacha20poly1305.NonceSizeX {
		return nil, errors.New("the vault file has an unsupported format")
	}
	key, err := f.KDF.derive(passphrase)
	if err != nil {
		return nil, err
	}
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, err
	}
	plain, err := aead.Open(nil, f.Nonce, f.Data, f.header())
	if err != nil {
		return nil, ErrWrongPassphrase
	}
	v := &Vault{path: path, key: key, kdf: f.KDF}
	if err := json.Unmarshal(plain, &v.Data); err != nil {
		return nil, err
	}
	clear(plain)
	if v.Data.Credentials == nil {
		v.Data.Credentials = map[string]*Credential{}
	}
	return v, nil
}

// CheckPassphrase reports whether passphrase is the one that opened this vault.
func (v *Vault) CheckPassphrase(passphrase string) bool {
	key, err := v.kdf.derive(passphrase)
	return err == nil && subtle.ConstantTimeCompare(key, v.key) == 1
}

func (v *Vault) SetPassphrase(passphrase string) error {
	if len([]rune(passphrase)) < MinPassphrase {
		return fmt.Errorf("the passphrase needs at least %d characters", MinPassphrase)
	}
	kdf := newKDF()
	key, err := kdf.derive(passphrase)
	if err != nil {
		return err
	}
	oldKDF, oldKey := v.kdf, v.key
	v.kdf, v.key = kdf, key
	if err := v.Save(); err != nil {
		v.kdf, v.key = oldKDF, oldKey
		return err
	}
	return nil
}

// Save encrypts the vault and replaces the file in one step.
func (v *Vault) Save() error {
	plain, err := json.Marshal(v.Data)
	if err != nil {
		return err
	}
	defer clear(plain)
	aead, err := chacha20poly1305.NewX(v.key)
	if err != nil {
		return err
	}
	f := fileFormat{Version: 1, KDF: v.kdf, Cipher: "xchacha20poly1305", Nonce: make([]byte, chacha20poly1305.NonceSizeX)}
	rand.Read(f.Nonce)
	f.Data = aead.Seal(nil, f.Nonce, plain, f.header())
	out, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(v.path), ".vault-*") // created with mode 0600
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err = tmp.Write(out); err == nil {
		err = tmp.Sync()
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	return os.Rename(tmp.Name(), v.path)
}

// Close wipes the key. Go may have copied other values, so this is best effort.
func (v *Vault) Close() {
	clear(v.key)
	clear(v.Data.TOTPSecret)
	v.Data = Data{}
}
