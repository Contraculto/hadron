package crypto

import (
	"bytes"
	"fmt"
	"io"

	"github.com/ProtonMail/go-crypto/openpgp/packet"
)

// DecryptBlockLimit decrypts one SEIPDv1 or SEIPDv2/AEAD block like DecryptBlock,
// but reads at most maxPlain bytes of literal plaintext and fails when the
// block yields more. The SEIPDv1 MDC or SEIPDv2 final authentication tag is
// still verified via Close before returning.
func (sk *SessionKey) DecryptBlockLimit(ciphertext []byte, maxPlain int64) ([]byte, error) {
	if maxPlain <= 0 {
		return nil, fmt.Errorf("maxPlain must be positive, got %d", maxPlain)
	}
	c, err := sk.cipher()
	if err != nil {
		return nil, err
	}
	pr := packet.NewReader(bytes.NewReader(ciphertext))
	for {
		p, err := pr.Next()
		if err != nil {
			return nil, fmt.Errorf("read block packet: %w", err)
		}
		se, ok := p.(*packet.SymmetricallyEncrypted)
		if !ok {
			continue
		}
		r, err := se.Decrypt(c, sk.Key)
		if err != nil {
			return nil, fmt.Errorf("decrypt block: %w", err)
		}
		body, err := blockLiteralBody(r)
		if err != nil {
			_ = r.Close()
			return nil, err
		}
		plain, err := readBoundedPlaintext(body, maxPlain)
		if err != nil {
			_ = r.Close()
			return nil, fmt.Errorf("read literal data: %w", err)
		}
		if err := r.Close(); err != nil {
			return nil, fmt.Errorf("decrypt block (integrity check): %w", err)
		}
		return plain, nil
	}
}

func blockLiteralBody(r io.Reader) (io.Reader, error) {
	lr := packet.NewReader(r)
	p, err := lr.Next()
	if err != nil {
		return nil, fmt.Errorf("read literal packet: %w", err)
	}
	if comp, ok := p.(*packet.Compressed); ok {
		lr = packet.NewReader(comp.LimitedBodyReader(nil))
		p, err = lr.Next()
		if err != nil {
			return nil, fmt.Errorf("read compressed literal packet: %w", err)
		}
	}
	ld, ok := p.(*packet.LiteralData)
	if !ok {
		return nil, fmt.Errorf("expected literal data packet, got %T", p)
	}
	return ld.Body, nil
}
