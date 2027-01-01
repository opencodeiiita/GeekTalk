package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/opencodeiiita/GeekTalk/internal/identity"
)

// runCommand executes the command tree with args, stdin and an isolated data
// directory, and returns stdout, stderr and the error.
func runCommand(t *testing.T, args []string, stdin string) (string, string, error) {
	t.Helper()

	rootCmd := newRootCmd()

	var stdout, stderr bytes.Buffer
	rootCmd.SetOut(&stdout)
	rootCmd.SetErr(&stderr)
	rootCmd.SetIn(strings.NewReader(stdin))
	rootCmd.SetArgs(args)

	err := rootCmd.Execute()

	return stdout.String(), stderr.String(), err
}

func TestIdentityNewWritesKeystoreAndPrintsPublicInfo(t *testing.T) {
	t.Setenv(passphraseEnv, "correct horse battery staple")

	dataDir := t.TempDir()
	args := []string{"identity", "new", "--data-dir", dataDir}

	stdout, stderr, err := runCommand(t, args, "")
	if err != nil {
		t.Fatalf("identity new: %v", err)
	}

	keystorePath := identity.DefaultKeystorePath(dataDir)
	if _, statErr := os.Stat(keystorePath); statErr != nil {
		t.Fatalf("keystore not created at %s: %v", keystorePath, statErr)
	}

	for _, want := range []string{"address:", "node_id:", "public_key:", keystorePath} {
		if !strings.Contains(stdout, want) {
			t.Fatalf("stdout is missing %q:\n%s", want, stdout)
		}
	}

	assertNoSecrets(t, stdout, stderr, "correct horse battery staple")
}

func TestIdentityNewJSONOutput(t *testing.T) {
	t.Setenv(passphraseEnv, "json passphrase")

	dataDir := t.TempDir()
	stdout, _, err := runCommand(t, []string{"identity", "new", "--data-dir", dataDir, "--json"}, "")
	if err != nil {
		t.Fatalf("identity new --json: %v", err)
	}

	var info identityInfo
	if err := json.Unmarshal([]byte(strings.TrimSpace(stdout)), &info); err != nil {
		t.Fatalf("decode JSON output: %v\n%s", err, stdout)
	}
	if info.Address == "" || info.NodeID == "" || info.PublicKey == "" {
		t.Fatalf("JSON output is missing public fields: %+v", info)
	}
	if _, err := hex.DecodeString(info.PublicKey); err != nil {
		t.Fatalf("public_key is not hex: %v", err)
	}
	if info.KeystorePath != identity.DefaultKeystorePath(dataDir) {
		t.Fatalf("keystore_path = %q, want %q", info.KeystorePath, identity.DefaultKeystorePath(dataDir))
	}
}

func TestIdentityNewRefusesOverwriteWithoutForce(t *testing.T) {
	t.Setenv(passphraseEnv, "overwrite passphrase")

	dataDir := t.TempDir()
	if _, _, err := runCommand(t, []string{"identity", "new", "--data-dir", dataDir}, ""); err != nil {
		t.Fatalf("first identity new: %v", err)
	}

	if _, _, err := runCommand(t, []string{"identity", "new", "--data-dir", dataDir}, ""); err == nil {
		t.Fatal("identity new overwrote an existing keystore without --force")
	} else if !strings.Contains(err.Error(), "--force") {
		t.Fatalf("error should mention --force, got: %v", err)
	}
}

func TestIdentityNewForceReplacesIdentity(t *testing.T) {
	t.Setenv(passphraseEnv, "force passphrase")

	dataDir := t.TempDir()
	firstOut, _, err := runCommand(t, []string{"identity", "new", "--data-dir", dataDir, "--json"}, "")
	if err != nil {
		t.Fatalf("first identity new: %v", err)
	}

	secondOut, _, err := runCommand(t, []string{"identity", "new", "--data-dir", dataDir, "--json", "--force"}, "")
	if err != nil {
		t.Fatalf("identity new --force: %v", err)
	}

	var first, second identityInfo
	if err := json.Unmarshal([]byte(strings.TrimSpace(firstOut)), &first); err != nil {
		t.Fatalf("decode first output: %v", err)
	}
	if err := json.Unmarshal([]byte(strings.TrimSpace(secondOut)), &second); err != nil {
		t.Fatalf("decode second output: %v", err)
	}
	if first.Address == second.Address {
		t.Fatal("--force produced the same identity instead of a new one")
	}
}

func TestIdentityShowWithEnvironmentPassphrase(t *testing.T) {
	t.Setenv(passphraseEnv, "show passphrase")

	dataDir := t.TempDir()
	newOut, _, err := runCommand(t, []string{"identity", "new", "--data-dir", dataDir, "--json"}, "")
	if err != nil {
		t.Fatalf("identity new: %v", err)
	}

	showOut, _, err := runCommand(t, []string{"identity", "show", "--data-dir", dataDir, "--json"}, "")
	if err != nil {
		t.Fatalf("identity show: %v", err)
	}

	var created, shown identityInfo
	if err := json.Unmarshal([]byte(strings.TrimSpace(newOut)), &created); err != nil {
		t.Fatalf("decode new output: %v", err)
	}
	if err := json.Unmarshal([]byte(strings.TrimSpace(showOut)), &shown); err != nil {
		t.Fatalf("decode show output: %v", err)
	}
	if created.Address != shown.Address || created.NodeID != shown.NodeID || created.PublicKey != shown.PublicKey {
		t.Fatalf("show does not match new:\ncreated %+v\nshown   %+v", created, shown)
	}
}

func TestIdentityShowWithPipedPassphrase(t *testing.T) {
	t.Setenv(passphraseEnv, "")

	dataDir := t.TempDir()
	// identity new with a single piped passphrase: non-TTY input is not confirmed.
	if _, _, err := runCommand(t, []string{"identity", "new", "--data-dir", dataDir}, "piped passphrase\n"); err != nil {
		t.Fatalf("identity new with piped passphrase: %v", err)
	}

	showOut, _, err := runCommand(t, []string{"identity", "show", "--data-dir", dataDir}, "piped passphrase\n")
	if err != nil {
		t.Fatalf("identity show with piped passphrase: %v", err)
	}
	if !strings.Contains(showOut, "address:") {
		t.Fatalf("show output is missing the address:\n%s", showOut)
	}
}

func TestIdentityShowMissingKeystore(t *testing.T) {
	t.Setenv(passphraseEnv, "anything")

	_, _, err := runCommand(t, []string{"identity", "show", "--data-dir", t.TempDir()}, "")
	if err == nil {
		t.Fatal("identity show succeeded without a keystore")
	}
	if !strings.Contains(err.Error(), "identity new") {
		t.Fatalf("error should point at identity new, got: %v", err)
	}
}

func TestIdentityShowWrongPassphrase(t *testing.T) {
	t.Setenv(passphraseEnv, "right passphrase")

	dataDir := t.TempDir()
	if _, _, err := runCommand(t, []string{"identity", "new", "--data-dir", dataDir}, ""); err != nil {
		t.Fatalf("identity new: %v", err)
	}

	t.Setenv(passphraseEnv, "wrong passphrase")
	_, _, err := runCommand(t, []string{"identity", "show", "--data-dir", dataDir}, "")
	if err == nil {
		t.Fatal("identity show accepted the wrong passphrase")
	}
}

func TestIdentityNewRejectsEmptyPassphrase(t *testing.T) {
	t.Setenv(passphraseEnv, "")

	_, _, err := runCommand(t, []string{"identity", "new", "--data-dir", t.TempDir()}, "\n\n")
	if err == nil {
		t.Fatal("identity new accepted an empty passphrase")
	}
	if !strings.Contains(err.Error(), "must not be empty") {
		t.Fatalf("error should mention the empty passphrase, got: %v", err)
	}
}

func TestIdentityVerifyValidAddress(t *testing.T) {
	id, err := identity.Generate()
	if err != nil {
		t.Fatalf("generate identity: %v", err)
	}

	address := id.Addr.String()

	stdout, _, err := runCommand(t, []string{"identity", "verify", address}, "")
	if err != nil {
		t.Fatalf("identity verify: %v", err)
	}
	if !strings.Contains(stdout, address) || !strings.Contains(stdout, "valid:    true") {
		t.Fatalf("verify output is wrong:\n%s", stdout)
	}

	jsonOut, _, err := runCommand(t, []string{"identity", "verify", address, "--json"}, "")
	if err != nil {
		t.Fatalf("identity verify --json: %v", err)
	}

	var info verifyInfo
	if err := json.Unmarshal([]byte(strings.TrimSpace(jsonOut)), &info); err != nil {
		t.Fatalf("decode verify JSON: %v", err)
	}
	if !info.Valid || info.Address != address || info.NodeID != id.ID.String() {
		t.Fatalf("verify JSON is wrong: %+v", info)
	}
}

func TestIdentityVerifyRejectsBadAddress(t *testing.T) {
	for _, bad := range []string{"", "not-an-address", "1111111111111111111111111111111111111111"} {
		if _, _, err := runCommand(t, []string{"identity", "verify", bad}, ""); err == nil {
			t.Fatalf("identity verify accepted %q", bad)
		}
	}
}

// assertNoSecrets fails when any private material appears in the output.
func assertNoSecrets(t *testing.T, stdout, stderr, passphrase string) {
	t.Helper()

	combined := stdout + stderr
	if passphrase != "" && strings.Contains(combined, passphrase) {
		t.Fatal("the passphrase was printed")
	}
	for _, marker := range []string{"private_key", "seed", "private"} {
		if strings.Contains(strings.ToLower(combined), marker) {
			t.Fatalf("output mentions %q", marker)
		}
	}
}

func TestIdentityKeystoreStaysInDataDir(t *testing.T) {
	t.Setenv(passphraseEnv, "location passphrase")

	dataDir := t.TempDir()
	if _, _, err := runCommand(t, []string{"identity", "new", "--data-dir", dataDir}, ""); err != nil {
		t.Fatalf("identity new: %v", err)
	}

	entries, err := os.ReadDir(dataDir)
	if err != nil {
		t.Fatalf("read data dir: %v", err)
	}
	found := false
	for _, entry := range entries {
		if entry.Name() == identity.KeystoreFilename {
			found = true
		}
	}
	if !found {
		t.Fatalf("keystore file not found in %s, entries: %v", dataDir, entries)
	}

	// Nothing may be written next to the package sources: go test runs with the
	// working directory inside cmd/geektalk, so check the bare filename.
	if _, statErr := os.Stat(identity.KeystoreFilename); statErr == nil {
		t.Fatal("a keystore was written into the repository")
	} else if !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("check for a stray keystore: %v", statErr)
	}
}

func TestIdentityNewRespectsConfigDataDir(t *testing.T) {
	t.Setenv(passphraseEnv, "config passphrase")

	configDir := t.TempDir()
	configDataDir := t.TempDir()

	configPath := filepath.Join(configDir, "config.json")
	contents, err := json.Marshal(map[string]string{"data_dir": configDataDir})
	if err != nil {
		t.Fatalf("marshal config: %v", err)
	}
	if err := os.WriteFile(configPath, contents, 0o600); err != nil {
		t.Fatalf("write config file: %v", err)
	}

	stdout, _, err := runCommand(t, []string{"identity", "new", "--config", configPath, "--json"}, "")
	if err != nil {
		t.Fatalf("identity new --config: %v", err)
	}

	var info identityInfo
	if err := json.Unmarshal([]byte(strings.TrimSpace(stdout)), &info); err != nil {
		t.Fatalf("decode JSON output: %v\n%s", err, stdout)
	}

	wantPath := identity.DefaultKeystorePath(configDataDir)
	if info.KeystorePath != wantPath {
		t.Fatalf("keystore_path = %q, want %q", info.KeystorePath, wantPath)
	}
	if _, statErr := os.Stat(wantPath); statErr != nil {
		t.Fatalf("keystore not created at %q: %v", wantPath, statErr)
	}
}
