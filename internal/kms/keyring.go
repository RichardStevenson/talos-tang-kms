package kms

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
)

const maxKeyIDLength = 32

var keyIDPattern = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,32}$`)

func loadKeyring(path string) (string, map[string]cipher.AEAD, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", nil, fmt.Errorf("open KMS keyring: %w", err)
	}
	defer f.Close()
	const limit = 64 << 10
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || len(b) > limit {
		return "", nil, errors.New("failed to read KMS keyring within size limit")
	}
	defer clear(b)
	var cfg uniqueObject
	var active string
	var entries uniqueObject
	if err := json.Unmarshal(b, &cfg); err != nil || len(cfg) != 2 {
		return "", nil, errors.New("invalid KMS keyring JSON")
	}
	if json.Unmarshal(cfg["active"], &active) != nil || json.Unmarshal(cfg["keys"], &entries) != nil {
		return "", nil, errors.New("invalid KMS keyring fields")
	}
	if _, ok := entries[active]; !ok {
		return "", nil, errors.New("active KMS key ID missing from keyring")
	}
	keys := make(map[string]cipher.AEAD, len(entries))
	for id, raw := range entries {
		var encoded string
		if err := json.Unmarshal(raw, &encoded); err != nil {
			return "", nil, errors.New("invalid KMS key encoding")
		}
		key, decodeErr := base64.StdEncoding.Strict().DecodeString(encoded)
		if decodeErr != nil || !keyIDPattern.MatchString(id) || len(key) != 32 {
			return "", nil, errors.New("invalid KMS key ID or AES-256 key length")
		}
		block, err := aes.NewCipher(key)
		clear(key)
		if err != nil {
			return "", nil, err
		}
		aead, err := cipher.NewGCMWithRandomNonce(block)
		if err != nil {
			return "", nil, err
		}
		keys[id] = aead
	}
	return active, keys, nil
}

// JSON's default last-key-wins behavior could silently discard a decryption
// key. Reject duplicate fields in the root object and duplicate IDs in keys.
type uniqueObject map[string]json.RawMessage

func (o *uniqueObject) UnmarshalJSON(data []byte) error {
	d := json.NewDecoder(bytes.NewReader(data))
	t, err := d.Token()
	if err != nil || t != json.Delim('{') {
		return errors.New("expected JSON object")
	}
	fields := uniqueObject{}
	for d.More() {
		t, err = d.Token()
		if err != nil {
			return err
		}
		name, ok := t.(string)
		if !ok {
			return errors.New("invalid JSON property")
		}
		if _, present := fields[name]; present {
			return errors.New("duplicate JSON property")
		}
		var value json.RawMessage
		if err = d.Decode(&value); err != nil {
			return err
		}
		fields[name] = value
	}
	if _, err := d.Token(); err != nil {
		return err
	}
	*o = fields
	return nil
}
