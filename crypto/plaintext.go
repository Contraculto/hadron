package crypto

import (
	"fmt"
	"io"
)

const (
	// MaxMetadataPlaintext caps decrypted OpenPGP metadata plaintext read by
	// Keyring.DecryptArmored and DecryptArmoredWithSignature (node passphrases,
	// key tokens, node keys are all far smaller than 1 MiB).
	MaxMetadataPlaintext = 1 << 20
	// MaxInlineNamePlaintext caps decrypted OpenPGP plaintext read by
	// Keyring.DecryptArmoredInlineChecked (link names and similar inline-signed
	// metadata).
	MaxInlineNamePlaintext = 1 << 20
)

// readBoundedPlaintext reads up to max bytes from r and fails without returning
// partial plaintext when r yields more than max bytes (e.g. from a compressed
// OpenPGP message bomb).
func readBoundedPlaintext(r io.Reader, max int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > max {
		return nil, fmt.Errorf("decrypted plaintext exceeds maximum of %d bytes", max)
	}
	return data, nil
}
