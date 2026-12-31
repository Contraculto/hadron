package session_test

import (
	"context"
	"os"
	"path/filepath"

	"github.com/Contraculto/hadron/auth"
	"github.com/Contraculto/hadron/drive"
	"github.com/Contraculto/hadron/session"
)

// Compile-checked version of the README usage snippet; never called by tests.
func readmeUsageExample(ctx context.Context, username, password, mailboxPass, totp string) (*drive.Client, error) {
	cacheRoot, err := os.UserCacheDir()
	if err != nil {
		return nil, err
	}
	store := session.Store{
		Service:    "myapp-proton",
		CacheDir:   filepath.Join(cacheRoot, "myapp", "proton"),
		AppVersion: "external-drive-myapp@1.0.0-alpha",
	}

	// Show auth.Disclosure to the user before prompting for credentials.
	sess, err := store.Login(ctx, auth.Credentials{
		Username: username,
		Password: password,
		TOTP:     func() (string, error) { return totp, nil },
	})
	if err != nil {
		return nil, err
	}
	if err := store.Save(sess); err != nil {
		return nil, err
	}
	// One-password accounts: mailboxPass == password. Two-password accounts:
	// pass the separate mailbox password here. This persists it in the OS keyring.
	if err := store.SaveMailboxPass(mailboxPass); err != nil {
		return nil, err
	}

	return store.Open(ctx)
}

var _ = readmeUsageExample
