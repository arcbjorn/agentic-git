package sshd

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"fmt"
	"os"

	"golang.org/x/crypto/ssh"
)

// GenerateHostKey creates an ed25519 SSH host key at path and returns its
// public fingerprint.
//
// ed25519 rather than RSA: smaller, faster, no key-size decision to get wrong,
// and supported by every git client that matters.
//
// The file is written 0600 before any content reaches it, so the private key is
// never briefly world-readable.
func GenerateHostKey(path string) (fingerprint string, err error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", fmt.Errorf("generate host key: %w", err)
	}

	block, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		return "", fmt.Errorf("marshal host key: %w", err)
	}

	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return "", fmt.Errorf("create host key: %w", err)
	}
	if _, err := f.Write(pem.EncodeToMemory(block)); err != nil {
		f.Close()
		return "", fmt.Errorf("write host key: %w", err)
	}
	if err := f.Close(); err != nil {
		return "", fmt.Errorf("close host key: %w", err)
	}

	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		return "", fmt.Errorf("derive public key: %w", err)
	}
	return ssh.FingerprintSHA256(sshPub), nil
}
