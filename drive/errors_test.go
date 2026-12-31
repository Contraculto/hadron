package drive

import (
	"errors"
	"fmt"
	"testing"
)

func TestErrorsAreSentinels(t *testing.T) {
	cases := []struct {
		err  error
		want error
	}{
		{fmt.Errorf("wrap: %w", ErrNotFound), ErrNotFound},
		{fmt.Errorf("wrap: %w", ErrNotAFolder), ErrNotAFolder},
		{fmt.Errorf("wrap: %w", ErrNotAFile), ErrNotAFile},
		{fmt.Errorf("wrap: %w", ErrNoActiveRevision), ErrNoActiveRevision},
		{fmt.Errorf("wrap: %w", ErrCryptoVerification), ErrCryptoVerification},
		{fmt.Errorf("wrap: %w", ErrNoHashKey), ErrNoHashKey},
		{fmt.Errorf("wrap: %w", ErrUnresolvedNode), ErrUnresolvedNode},
	}
	for _, c := range cases {
		if !errors.Is(c.err, c.want) {
			t.Fatalf("errors.Is(%v, %v) = false", c.err, c.want)
		}
	}
}
