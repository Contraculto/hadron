package crypto

import (
	"bytes"
	"io"

	"github.com/ProtonMail/go-crypto/openpgp/armor"
)

// pgpMessageType is the armor block type for an encrypted PGP message.
// go-crypto v1.4.1 exports PrivateKeyType and SignatureType but no
// PGPMessageType, so the standard block type string is spelled out here.
const pgpMessageType = "PGP MESSAGE"

// armorEncodeWriter wraps an io.Writer in an armored PGP message encoder.
func armorEncodeWriter(w io.Writer) (io.WriteCloser, error) {
	return armor.Encode(w, pgpMessageType, nil)
}

// ArmorPackets armors a raw key+data packet stream as a PGP MESSAGE.
func ArmorPackets(packets []byte) (string, error) {
	var buf bytes.Buffer
	w, err := armorEncodeWriter(&buf)
	if err != nil {
		return "", err
	}
	if _, err := w.Write(packets); err != nil {
		return "", err
	}
	if err := w.Close(); err != nil {
		return "", err
	}
	return buf.String(), nil
}
