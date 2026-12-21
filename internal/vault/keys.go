package vault

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"sync"

	"filippo.io/age"
	"filippo.io/age/armor"
	"github.com/zalando/go-keyring"
)

// Key modes.
const (
	ModeKeychain   = "keychain"
	ModePassphrase = "passphrase"
)

// ErrLocked means the vault cannot be opened without a passphrase, and there is
// no way to ask for one.
var ErrLocked = errors.New("the vault is locked: set ONCEENV_PASSPHRASE_FILE, or run this in a terminal")

// KeychainService is the service name of onceenv's keychain items. Tests and
// side-by-side installs override it with ONCEENV_KEYCHAIN_SERVICE.
func KeychainService() string {
	if s := os.Getenv("ONCEENV_KEYCHAIN_SERVICE"); s != "" {
		return s
	}
	return "onceenv"
}

// scryptWorkFactor is age's log2(N). 18 takes about a second on a laptop.
var scryptWorkFactor = 18

// SetScryptWorkFactorForTesting lowers the KDF cost. Tests only.
func SetScryptWorkFactorForTesting(n int) { scryptWorkFactor = n }

// SealPassphrase encrypts data to a passphrase as an armored age file.
func SealPassphrase(data []byte, pass string) (string, error) {
	r, err := age.NewScryptRecipient(pass)
	if err != nil {
		return "", err
	}
	r.SetWorkFactor(scryptWorkFactor)
	var sb strings.Builder
	aw := armor.NewWriter(&sb)
	w, err := age.Encrypt(aw, r)
	if err != nil {
		return "", err
	}
	if _, err := w.Write(data); err != nil {
		return "", err
	}
	if err := w.Close(); err != nil {
		return "", err
	}
	if err := aw.Close(); err != nil {
		return "", err
	}
	return sb.String(), nil
}

// OpenPassphrase reverses SealPassphrase.
func OpenPassphrase(armored, pass string) ([]byte, error) {
	id, err := age.NewScryptIdentity(pass)
	if err != nil {
		return nil, err
	}
	id.SetMaxWorkFactor(22)
	r, err := age.Decrypt(armor.NewReader(strings.NewReader(armored)), id)
	if err != nil {
		var no *age.NoIdentityMatchError
		if errors.As(err, &no) {
			return nil, errors.New("wrong passphrase")
		}
		return nil, fmt.Errorf("cannot decrypt: %w", err)
	}
	return io.ReadAll(r)
}

// The keyring library does not promise to be safe for concurrent use.
var kcMu sync.Mutex

func kcSet(service, user, v string) error {
	kcMu.Lock()
	defer kcMu.Unlock()
	return keyring.Set(service, user, v)
}

func kcGet(service, user string) (string, error) {
	kcMu.Lock()
	defer kcMu.Unlock()
	return keyring.Get(service, user)
}

func kcDelete(service, user string) {
	kcMu.Lock()
	defer kcMu.Unlock()
	keyring.Delete(service, user)
}

func newMaster() []byte {
	k := make([]byte, 32)
	rand.Read(k) // never fails since Go 1.24
	return k
}

func keychainPut(vaultID string, master []byte) error {
	if err := kcSet(KeychainService(), vaultID, base64.StdEncoding.EncodeToString(master)); err != nil {
		return err
	}
	// Read it back: some Linux sessions accept a write into a store that
	// vanishes, and losing this key loses the vault.
	got, err := kcGet(KeychainService(), vaultID)
	if err != nil {
		return err
	}
	if got != base64.StdEncoding.EncodeToString(master) {
		return errors.New("the OS keychain did not return what was stored")
	}
	return nil
}

func keychainGet(vaultID string) ([]byte, error) {
	s, err := kcGet(KeychainService(), vaultID)
	if errors.Is(err, keyring.ErrNotFound) {
		return nil, fmt.Errorf("the master key for this vault is not in the OS keychain (service %q). "+
			"If you have a backup, run: onceenv restore <file>", KeychainService())
	}
	if err != nil {
		return nil, fmt.Errorf("cannot read the OS keychain: %w", err)
	}
	k, err := base64.StdEncoding.DecodeString(s)
	if err != nil || len(k) != 32 {
		return nil, errors.New("the keychain item for this vault is malformed")
	}
	return k, nil
}

func seqGet(vaultID string) (uint64, error) {
	s, err := kcGet(KeychainService(), vaultID+".seq")
	if errors.Is(err, keyring.ErrNotFound) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	return strconv.ParseUint(s, 10, 64)
}

func seqPut(vaultID string, n uint64) error {
	return kcSet(KeychainService(), vaultID+".seq", strconv.FormatUint(n, 10))
}

func keychainDelete(vaultID string) {
	kcDelete(KeychainService(), vaultID)
	kcDelete(KeychainService(), vaultID+".seq")
}
