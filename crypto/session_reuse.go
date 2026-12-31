package crypto

import (
	"bytes"
	"crypto"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp/armor"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
)

// SessionKeyFromArmored extracts the symmetric session key used to encrypt an
// armored OpenPGP message to this keyring. Proton's move and rename contracts
// require reusing the original session keys rather than generating new ones.
func (kr *Keyring) SessionKeyFromArmored(armoredText string) (*SessionKey, error) {
	if kr == nil {
		return nil, errors.New("no keyring to decrypt session key")
	}
	block, err := armor.Decode(strings.NewReader(armoredText))
	if err != nil {
		return nil, fmt.Errorf("decode armor: %w", err)
	}
	pr := packet.NewReader(block.Body)
	for {
		p, err := pr.Next()
		if err != nil {
			return nil, errors.New("no decryptable session key in message")
		}
		ek, ok := p.(*packet.EncryptedKey)
		if !ok {
			continue
		}
		for _, dk := range kr.entities.DecryptionKeys() {
			if dk.PrivateKey == nil || dk.PrivateKey.Encrypted {
				continue
			}
			if err := ek.Decrypt(dk.PrivateKey, nil); err == nil && len(ek.Key) > 0 {
				algo := ek.CipherFunc
				if algo == 0 {
					algo = packet.CipherAES256
				}
				if !algo.IsSupported() || algo.KeySize() != len(ek.Key) {
					return nil, fmt.Errorf("session key length %d does not match cipher %v", len(ek.Key), algo)
				}
				return &SessionKey{Key: ek.Key, Algo: algo, AEAD: ek.Version == 6}, nil
			}
		}
	}
}

func (sk *SessionKey) cipher() (packet.CipherFunction, error) {
	if sk == nil || len(sk.Key) == 0 {
		return 0, errors.New("empty session key")
	}
	c := sk.Algo
	if c == 0 {
		c = packet.CipherAES256
	}
	if c.KeySize() != len(sk.Key) {
		return 0, fmt.Errorf("session key length %d does not match cipher %v", len(sk.Key), c)
	}
	return c, nil
}

func serializeKeyPackets(w io.Writer, sk *SessionKey, to *Keyring) error {
	if to == nil || len(to.entities) == 0 {
		return errors.New("empty recipient keyring")
	}
	c, err := sk.cipher()
	if err != nil {
		return err
	}
	seen := map[uint64]bool{}
	for _, e := range to.entities {
		ek, ok := e.EncryptionKey(time.Now())
		if !ok || seen[ek.PublicKey.KeyId] {
			continue
		}
		seen[ek.PublicKey.KeyId] = true
		if err := packet.SerializeEncryptedKey(w, ek.PublicKey, c, sk.Key, nil); err != nil {
			return err
		}
	}
	if len(seen) == 0 {
		return errors.New("no encryption key in recipient keyring")
	}
	return nil
}

// RewrapArmoredData takes an armored message encrypted to kr's keyring, wraps
// its existing session key with a fresh PKESK packet to `to`, and keeps the
// original encrypted data packet bytes verbatim. Proton's link move contract
// checks that the passphrase data packet is unchanged when re-parented.
func (kr *Keyring) RewrapArmoredData(originalArmored string, to *Keyring) (string, error) {
	sk, err := kr.SessionKeyFromArmored(originalArmored)
	if err != nil {
		return "", err
	}
	block, err := armor.Decode(strings.NewReader(originalArmored))
	if err != nil {
		return "", fmt.Errorf("decode original armor: %w", err)
	}
	raw, err := io.ReadAll(block.Body)
	if err != nil {
		return "", fmt.Errorf("read original packets: %w", err)
	}
	dataStart, err := firstNonPKESKOffset(raw)
	if err != nil {
		return "", err
	}
	var pk bytes.Buffer
	if err := serializeKeyPackets(&pk, sk, to); err != nil {
		return "", err
	}
	combined := make([]byte, 0, pk.Len()+len(raw)-dataStart)
	combined = append(combined, pk.Bytes()...)
	combined = append(combined, raw[dataStart:]...)
	return ArmorPackets(combined)
}

// firstNonPKESKOffset returns the byte offset of the first packet in an
// OpenPGP packet stream whose tag is not 1 (Public-Key Encrypted Session Key).
// Only leading PKESK packets are length-parsed, so partial-length SEIPD data
// packets are never reparsed or re-serialized.
func firstNonPKESKOffset(raw []byte) (int, error) {
	i := 0
	for i < len(raw) {
		hdr := raw[i]
		if hdr&0x80 == 0 {
			return 0, errors.New("invalid OpenPGP packet header byte")
		}
		if hdr&0x40 != 0 {
			tag := int(hdr & 0x3f)
			if i+2 > len(raw) {
				return 0, io.ErrUnexpectedEOF
			}
			l := int(raw[i+1])
			j := i + 2
			var bodyLen uint64
			switch {
			case l < 192:
				bodyLen = uint64(l)
			case l >= 192 && l < 224:
				if j >= len(raw) {
					return 0, io.ErrUnexpectedEOF
				}
				bodyLen = uint64((l-192)<<8) + uint64(raw[j]) + 192
				j++
			case l == 255:
				if j+4 > len(raw) {
					return 0, io.ErrUnexpectedEOF
				}
				bodyLen = uint64(binary.BigEndian.Uint32(raw[j : j+4]))
				j += 4
			default:
				return 0, errors.New("unexpected partial length on PKESK packet")
			}
			if tag != 1 {
				return i, nil
			}
			if bodyLen > uint64(len(raw)-j) {
				return 0, io.ErrUnexpectedEOF
			}
			i = j + int(bodyLen)
			continue
		}

		tag := int((hdr >> 2) & 0x0f)
		lenType := int(hdr & 3)
		j := i + 1
		var bodyLen uint64
		switch lenType {
		case 0:
			if j >= len(raw) {
				return 0, io.ErrUnexpectedEOF
			}
			bodyLen = uint64(raw[j])
			j++
		case 1:
			if j+2 > len(raw) {
				return 0, io.ErrUnexpectedEOF
			}
			bodyLen = uint64(binary.BigEndian.Uint16(raw[j : j+2]))
			j += 2
		case 2:
			if j+4 > len(raw) {
				return 0, io.ErrUnexpectedEOF
			}
			bodyLen = uint64(binary.BigEndian.Uint32(raw[j : j+4]))
			j += 4
		default:
			return 0, errors.New("indeterminate old-format PKESK length")
		}
		if tag != 1 {
			return i, nil
		}
		if bodyLen > uint64(len(raw)-j) {
			return 0, io.ErrUnexpectedEOF
		}
		i = j + int(bodyLen)
	}
	return 0, errors.New("no data packet after PKESK")
}

type onlyWriter struct{ io.Writer }

func (onlyWriter) Close() error { return nil }

// EncryptArmoredSignedReuse encrypts plaintext to to with an inline binary
// signature from signer while reusing sk's session key.
func (sk *SessionKey) EncryptArmoredSignedReuse(plaintext []byte, to, signer *Keyring) (string, error) {
	c, err := sk.cipher()
	if err != nil {
		return "", err
	}
	seEntity := signer.signingEntity()
	if seEntity == nil {
		return "", errors.New("no signing key in signer keyring")
	}
	clock := signer.clockFn()
	now := clock()
	signKey, ok := seEntity.SigningKey(now)
	if !ok || signKey.PrivateKey == nil || signKey.PrivateKey.Encrypted {
		return "", errors.New("no unlocked signing key in signer keyring")
	}
	var raw bytes.Buffer
	if err := serializeKeyPackets(&raw, sk, to); err != nil {
		return "", err
	}
	se, err := packet.SerializeSymmetricallyEncrypted(&raw, c, false, packet.CipherSuite{}, sk.Key, nil)
	if err != nil {
		return "", err
	}
	fail := func(e error) (string, error) {
		_ = se.Close()
		return "", e
	}

	cfg := &packet.Config{Time: clock}
	sigHash := cfg.Hash()
	if sigHash == 0 {
		sigHash = crypto.SHA256
	}
	keyID := signKey.PublicKey.KeyId
	sig := &packet.Signature{
		Version:      signKey.PublicKey.Version,
		SigType:      packet.SigTypeBinary,
		PubKeyAlgo:   signKey.PublicKey.PubKeyAlgo,
		Hash:         sigHash,
		CreationTime: now,
		IssuerKeyId:  &keyID,
		Metadata: &packet.LiteralData{
			Format:   'b',
			FileName: "",
			Time:     0,
		},
	}
	var salt []byte
	opsVersion := 3
	if sig.Version == 6 {
		opsVersion = 6
		salt, err = packet.SignatureSaltForHash(sigHash, cfg.Random())
		if err != nil {
			return fail(err)
		}
		if err := sig.SetSalt(salt); err != nil {
			return fail(err)
		}
	}
	h, err := sig.PrepareSign(cfg)
	if err != nil {
		return fail(err)
	}
	ops := &packet.OnePassSignature{
		Version:        opsVersion,
		SigType:        packet.SigTypeBinary,
		Hash:           sigHash,
		PubKeyAlgo:     signKey.PublicKey.PubKeyAlgo,
		KeyId:          keyID,
		IsLast:         true,
		Salt:           salt,
		KeyFingerprint: signKey.PublicKey.Fingerprint,
	}
	if err := ops.Serialize(se); err != nil {
		return fail(err)
	}
	lw, err := packet.SerializeLiteral(onlyWriter{se}, true, "", 0)
	if err != nil {
		return fail(err)
	}
	if _, err := lw.Write(plaintext); err != nil {
		return fail(err)
	}
	if _, err := h.Write(plaintext); err != nil {
		return fail(err)
	}
	if err := sig.Sign(h, signKey.PrivateKey, cfg); err != nil {
		return fail(err)
	}
	if err := lw.Close(); err != nil {
		return fail(err)
	}
	if err := sig.Serialize(se); err != nil {
		return fail(err)
	}
	if err := se.Close(); err != nil {
		return "", err
	}
	return ArmorPackets(raw.Bytes())
}
