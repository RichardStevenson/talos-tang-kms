// Command smoke checks Talos-format KMS tokens on a disposable LUKS2 file.
package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"time"

	"github.com/siderolabs/kms-client/api/kms"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
)

const disk = "/fixture/volume.luks2"

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run() error {
	if len(os.Args) != 2 {
		return errors.New("usage: smoke {enroll|verify|stock|unavailable|reject-seal}")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if os.Args[1] == "stock" {
		blob, err := readToken(ctx)
		if err != nil {
			return err
		}
		key, err := command(ctx, blob, "clevis", "decrypt")
		if err != nil {
			return err
		}
		return verifySlot(ctx, key)
	}

	conn, err := grpc.NewClient("127.0.0.1:405", grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		return err
	}
	defer conn.Close()
	client := kms.NewKMSServiceClient(conn)

	switch os.Args[1] {
	case "enroll", "reject-seal":
		secret := make([]byte, 32)
		defer clear(secret)
		if _, err := rand.Read(secret); err != nil {
			return err
		}
		sealed, err := client.Seal(ctx, &kms.Request{NodeUuid: "d6660513-e005-4c98-a313-927b99ecf290", Data: secret}, grpc.WaitForReady(true))
		if os.Args[1] == "reject-seal" {
			return expectBackendFailure(err)
		}
		if err != nil {
			return fmt.Errorf("seal: %w", err)
		}
		return enroll(ctx, secret, sealed.Data)
	case "verify", "unavailable":
		blob, err := readToken(ctx)
		if err != nil {
			return err
		}
		// Use a different UUID. Recovery is deliberately bound only to Tang.
		recovered, err := client.Unseal(ctx, &kms.Request{NodeUuid: "77149fb0-f195-4d17-beb2-d62b360c1fd9", Data: blob}, grpc.WaitForReady(true))
		if os.Args[1] == "unavailable" {
			return expectBackendFailure(err)
		}
		if err != nil {
			return fmt.Errorf("unseal: %w", err)
		}
		return verifySlot(ctx, recovered.Data)
	default:
		return errors.New("unknown smoke operation")
	}
}

func expectBackendFailure(err error) error {
	// Distinguish a Tang failure returned by a running KMS from a dead RPC listener.
	if status.Code(err) != codes.Unavailable || status.Convert(err).Message() != "Tang operation failed" {
		return fmt.Errorf("expected an unavailable Tang backend from the live KMS, got %v", err)
	}
	return nil
}

// The LUKS2 token shape used by Talos/go-blockdevice.
type diskToken struct {
	UserData struct {
		SealedData []byte `json:"sealedData"`
	} `json:"UserData"`
	Type     string   `json:"type"`
	Keyslots []string `json:"keyslots"`
}

func enroll(ctx context.Context, secret, blob []byte) error {
	if len(blob) == 0 || bytes.Contains(blob, secret) {
		return errors.New("invalid sealed token")
	}
	// Never format an existing file, symlink or device.
	f, err := os.OpenFile(disk, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	if err := f.Truncate(64 << 20); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}

	// Talos uses padded base64 of the original 32 bytes for the LUKS slot.
	key := base64.StdEncoding.AppendEncode(nil, secret)
	defer clear(key)
	_, err = command(ctx, key, "cryptsetup", "luksFormat", "--batch-mode", "--type", "luks2",
		"--key-slot", "0", "--key-file=-", "--pbkdf", "argon2id", "--pbkdf-memory", "32768", "--pbkdf-force-iterations", "4", disk)
	if err != nil {
		return err
	}
	token := diskToken{Type: "sideroKMS", Keyslots: []string{}}
	token.UserData.SealedData = blob
	encoded, err := json.Marshal(token)
	if err != nil {
		return err
	}
	_, err = command(ctx, encoded, "cryptsetup", "token", "import", disk, "--token-id", "0", "--json-file=-")
	return err
}

func readToken(ctx context.Context) ([]byte, error) {
	encoded, err := command(ctx, nil, "cryptsetup", "token", "export", disk, "--token-id", "0", "--json-file=-")
	if err != nil {
		return nil, err
	}
	var token diskToken
	if err := json.Unmarshal(encoded, &token); err != nil {
		return nil, err
	}
	if token.Type != "sideroKMS" || token.Keyslots == nil || len(token.Keyslots) != 0 || len(token.UserData.SealedData) == 0 {
		return nil, errors.New("invalid Talos token metadata")
	}
	return token.UserData.SealedData, nil
}

func verifySlot(ctx context.Context, secret []byte) error {
	defer clear(secret)
	if len(secret) != 32 {
		return errors.New("wrong recovered secret size")
	}
	key := base64.StdEncoding.AppendEncode(nil, secret)
	defer clear(key)
	_, err := command(ctx, key, "cryptsetup", "luksOpen", "--test-passphrase", "--key-slot", "0", "--key-file=-", disk)
	return err
}

func command(ctx context.Context, input []byte, name string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Stdin = bytes.NewReader(input)
	cmd.Stderr = os.Stderr
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("%s %s: %w", name, args[0], err)
	}
	return out, nil
}
