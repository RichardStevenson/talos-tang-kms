// Command smoke verifies KMS enrollment and recovery on a disposable LUKS2 file.
package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"github.com/siderolabs/kms-client/api/kms"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run() error {
	if len(os.Args) != 6 || (os.Args[1] != "enroll" && os.Args[1] != "recover") {
		return errors.New("usage: smoke {enroll|recover} host:port certificate-directory node-uuid disk-fixture")
	}
	mode, target, certs, node, disk := os.Args[1], os.Args[2], os.Args[3], os.Args[4], os.Args[5]
	pair, err := tls.LoadX509KeyPair(filepath.Join(certs, "client.crt"), filepath.Join(certs, "client.key"))
	if err != nil {
		return err
	}
	pem, err := os.ReadFile(filepath.Join(certs, "ca.crt"))
	if err != nil {
		return err
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pem) {
		return errors.New("invalid CA certificate")
	}
	config := &tls.Config{RootCAs: roots, Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS12}
	conn, err := grpc.NewClient(target, grpc.WithTransportCredentials(credentials.NewTLS(config)))
	if err != nil {
		return err
	}
	defer conn.Close()
	client := kms.NewKMSServiceClient(conn)

	if mode == "enroll" {
		return enroll(client, node, disk)
	}
	return recoverDisk(client, node, disk)
}

// Talos stores its sealedData field in go-blockdevice's UserData envelope.
// The empty keyslots array and the capitalization of UserData are significant.
// See siderolabs/go-blockdevice v2.0.37 encryption/luks/token.go and
// siderolabs/talos internal/pkg/encryption/keys/{kms,token}.go.
type diskToken struct {
	UserData struct {
		SealedData []byte `json:"sealedData"`
	} `json:"UserData"`
	Type     string   `json:"type"`
	Keyslots []string `json:"keyslots"`
}

func enroll(client kms.KMSServiceClient, node, disk string) error {
	// Own a fresh regular file before invoking a formatter. Never format an
	// existing path, including devices and symlinks.
	f, err := os.OpenFile(disk, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	if err := f.Truncate(64 << 20); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	passphrase := make([]byte, 32)
	if _, err := rand.Read(passphrase); err != nil {
		return err
	}
	defer clear(passphrase)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	sealed, err := client.Seal(ctx, &kms.Request{NodeUuid: node, Data: passphrase}, grpc.WaitForReady(true))
	if err != nil {
		return fmt.Errorf("seal: %w", err)
	}
	if len(sealed.Data) == 0 || bytes.Contains(sealed.Data, passphrase) {
		return errors.New("invalid sealed token")
	}
	// Talos uses padded base64 of the original 32 bytes for the LUKS slot.
	key := []byte(base64.StdEncoding.EncodeToString(passphrase))
	defer clear(key)
	_, err = cryptsetup(key, "luksFormat", "--batch-mode", "--type", "luks2", "--key-slot", "0", "--key-file=-", "--pbkdf", "argon2id", "--pbkdf-memory", "32768", "--pbkdf-force-iterations", "4", disk)
	if err != nil {
		return err
	}
	token := diskToken{Type: "sideroKMS", Keyslots: []string{}}
	token.UserData.SealedData = sealed.Data
	encoded, err := json.Marshal(token)
	if err != nil {
		return err
	}
	_, err = cryptsetup(encoded, "token", "import", disk, "--token-id", "0", "--json-file=-")
	return err
}

func recoverDisk(client kms.KMSServiceClient, node, disk string) error {
	info, err := os.Lstat(disk)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return errors.New("disk fixture must be a regular file")
	}
	encoded, err := cryptsetup(nil, "token", "export", disk, "--token-id", "0", "--json-file=-")
	if err != nil {
		return err
	}
	var token diskToken
	if err := json.Unmarshal(encoded, &token); err != nil {
		return err
	}
	if token.Type != "sideroKMS" || token.Keyslots == nil || len(token.Keyslots) != 0 || len(token.UserData.SealedData) == 0 {
		return errors.New("invalid exported Talos token")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	recovered, err := client.Unseal(ctx, &kms.Request{NodeUuid: node, Data: token.UserData.SealedData}, grpc.WaitForReady(true))
	if err != nil {
		return fmt.Errorf("unseal: %w", err)
	}
	if len(recovered.Data) != 32 {
		return errors.New("wrong recovered passphrase size")
	}
	defer clear(recovered.Data)
	key := []byte(base64.StdEncoding.EncodeToString(recovered.Data))
	defer clear(key)
	_, err = cryptsetup(key, "luksOpen", "--test-passphrase", "--key-slot", "0", "--key-file=-", disk)
	if err == nil {
		fmt.Println("Persisted Talos token recovered a working LUKS2 passphrase after KMS restart")
	}
	return err
}

func cryptsetup(input []byte, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "cryptsetup", args...)
	cmd.Stdin = bytes.NewReader(input)
	cmd.Stderr = os.Stderr
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("cryptsetup %s: %w", args[0], err)
	}
	return out, nil
}
