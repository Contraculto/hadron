package crypto

import (
	"bytes"
	"fmt"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/armor"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
)

func readDetachedSigPacket(t *testing.T, armoredSig string) *packet.Signature {
	t.Helper()
	block, err := armor.Decode(strings.NewReader(armoredSig))
	if err != nil {
		t.Fatalf("armor decode sig: %v", err)
	}
	p, err := packet.Read(block.Body)
	if err != nil {
		t.Fatalf("read signature packet: %v", err)
	}
	sig, ok := p.(*packet.Signature)
	if !ok {
		t.Fatalf("packet = %T, want Signature", p)
	}
	return sig
}

func TestKeyringClockControlsKeyAndSignatureTimestamps(t *testing.T) {
	fixed := time.Date(2026, 11, 20, 12, 34, 56, 0, time.UTC)
	clock := func() time.Time { return fixed }

	for _, aead := range []bool{false, true} {
		krLocked, lockedArmor, err := GenerateNodeKeyWithConfig("clock-node", []byte("pw-clock"), aead, clock)
		if err != nil {
			t.Fatalf("GenerateNodeKeyWithConfig(aead=%v): %v", aead, err)
		}
		ent := krLocked.entities[0]
		if !ent.PrimaryKey.CreationTime.Equal(fixed) {
			t.Fatalf("primary key creation time = %v, want %v", ent.PrimaryKey.CreationTime, fixed)
		}
		for _, sub := range ent.Subkeys {
			if !sub.PublicKey.CreationTime.Equal(fixed) {
				t.Fatalf("subkey creation time = %v, want %v", sub.PublicKey.CreationTime, fixed)
			}
		}
		primarySig, _ := ent.PrimarySelfSignature()
		if primarySig == nil || !primarySig.CreationTime.Equal(fixed) {
			t.Fatalf("self-signature creation time = %v, want %v", primarySig, fixed)
		}

		kr, err := UnlockNodeKey(lockedArmor, []byte("pw-clock"))
		if err != nil {
			t.Fatal(err)
		}
		kr.Clock = clock

		armoredSig, err := kr.SignDetached([]byte("payload"))
		if err != nil {
			t.Fatal(err)
		}
		if got := readDetachedSigPacket(t, armoredSig).CreationTime; !got.Equal(fixed) {
			t.Fatalf("SignDetached timestamp = %v, want %v", got, fixed)
		}

		rawSig, err := kr.SignDetachedRaw([]byte("payload"))
		if err != nil {
			t.Fatal(err)
		}
		rawP, err := packet.Read(bytes.NewReader(rawSig))
		if err != nil {
			t.Fatal(err)
		}
		if got := rawP.(*packet.Signature).CreationTime; !got.Equal(fixed) {
			t.Fatalf("SignDetachedRaw timestamp = %v, want %v", got, fixed)
		}

		msg, err := kr.EncryptArmoredSigned([]byte("signed payload"), nil, kr)
		if err != nil {
			t.Fatal(err)
		}
		mb, err := armor.Decode(strings.NewReader(msg))
		if err != nil {
			t.Fatal(err)
		}
		md, err := openpgp.ReadMessage(mb.Body, kr.entities, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(md.UnverifiedBody)
		if err != nil {
			t.Fatalf("read encrypted signed body: %v", err)
		}
		if string(body) != "signed payload" || md.Signature == nil || md.SignatureError != nil {
			t.Fatalf("inline message bad: body=%q sig=%v sigErr=%v", body, md.Signature != nil, md.SignatureError)
		}
		if !md.Signature.CreationTime.Equal(fixed) {
			t.Fatalf("EncryptArmoredSigned signature timestamp = %v, want %v", md.Signature.CreationTime, fixed)
		}

		// VerifyDetached with clock also accepts its own signatures.
		if err := kr.VerifyDetached([]byte("payload"), armoredSig); err != nil {
			t.Fatalf("VerifyDetached with clock: %v", err)
		}
		if err := kr.VerifyDetachedRaw([]byte("payload"), rawSig); err != nil {
			t.Fatalf("VerifyDetachedRaw with clock: %v", err)
		}
	}

	// Session-key-reuse signing path also uses signer.Clock.
	sk, err := GenerateSessionKey()
	if err != nil {
		t.Fatal(err)
	}
	signerKR := newTestKeyring(t, "reuse-clock")
	reuseClock := func() time.Time { return signerKR.entities[0].PrimaryKey.CreationTime.Add(time.Hour) }
	signerKR.Clock = reuseClock
	reuseMsg, err := sk.EncryptArmoredSignedReuse([]byte("reused name"), signerKR, signerKR)
	if err != nil {
		t.Fatal(err)
	}
	rb, err := armor.Decode(strings.NewReader(reuseMsg))
	if err != nil {
		t.Fatal(err)
	}
	md, err := openpgp.ReadMessage(rb.Body, signerKR.entities, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadAll(md.UnverifiedBody); err != nil {
		t.Fatal(err)
	}
	if md.Signature == nil || !md.Signature.CreationTime.Equal(signerKR.entities[0].PrimaryKey.CreationTime.Add(time.Hour)) {
		t.Fatalf("EncryptArmoredSignedReuse signature time = %+v", md.Signature)
	}
}

func TestKeyringNilClockFallsBackToTimeNow(t *testing.T) {
	kr := newTestKeyring(t, "now-clock")
	if kr.Clock != nil {
		t.Fatal("default keyring Clock should be nil")
	}
	before := time.Now().Add(-5 * time.Second)
	armoredSig, err := kr.SignDetached([]byte("x"))
	if err != nil {
		t.Fatal(err)
	}
	after := time.Now().Add(5 * time.Second)
	created := readDetachedSigPacket(t, armoredSig).CreationTime
	if created.Before(before) || created.After(after) {
		t.Fatalf("nil-clock signature timestamp %v outside [%v, %v]", created, before, after)
	}
}

func TestKeyringClockConcurrentUseRaceFree(t *testing.T) {
	kr := newTestKeyring(t, "race-clock")
	fixed := kr.entities[0].PrimaryKey.CreationTime.Add(time.Hour)
	kr.Clock = func() time.Time { return fixed }
	var wg sync.WaitGroup
	errCh := make(chan error, 64)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 5; j++ {
				sig, err := kr.SignDetached([]byte("data"))
				if err != nil {
					errCh <- err
					return
				}
				block, err := armor.Decode(strings.NewReader(sig))
				if err != nil {
					errCh <- err
					return
				}
				p, err := packet.Read(block.Body)
				if err != nil {
					errCh <- err
					return
				}
				if !p.(*packet.Signature).CreationTime.Equal(fixed) {
					errCh <- fmt.Errorf("concurrent signature timestamp mismatch")
					return
				}
				if _, err := kr.EncryptArmored([]byte("secret"), nil); err != nil {
					errCh <- err
					return
				}
			}
		}()
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}
}
