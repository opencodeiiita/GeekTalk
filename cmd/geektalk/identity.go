package main

import (
	"bufio"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/opencodeiiita/GeekTalk/internal/identity"
	"github.com/spf13/cobra"
	"golang.org/x/term"
)

// passphraseEnv is the environment variable read before any prompt is shown, so
// scripts and CI can supply the passphrase without a CLI flag that would leak
// into shell history and the process list.
const passphraseEnv = "GEEKTALK_PASSPHRASE"

// identityInfo is the public, printable description of an identity. It never
// carries the private key, the seed or the passphrase.
type identityInfo struct {
	Address      string `json:"address"`
	NodeID       string `json:"node_id"`
	PublicKey    string `json:"public_key"`
	KeystorePath string `json:"keystore_path,omitempty"`
}

// newIdentityCmd builds the `geektalk identity` command group.
func newIdentityCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "identity",
		Short: "Manage your GeekTalk identity.",
		Long: "Manage the Ed25519 identity GeekTalk stores in an encrypted keystore:\n" +
			"create a new one, show the current one, or verify an address.",
		RunE: func(cmd *cobra.Command, args []string) error {
			return cmd.Help()
		},
	}

	cmd.AddCommand(newIdentityNewCmd(), newIdentityShowCmd(), newIdentityVerifyCmd())

	return cmd
}

// newIdentityNewCmd creates `geektalk identity new`.
func newIdentityNewCmd() *cobra.Command {
	var (
		force  bool
		asJSON bool
	)

	cmd := &cobra.Command{
		Use:   "new",
		Short: "Create a new identity and save it to the encrypted keystore.",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			state, err := stateFrom(cmd)
			if err != nil {
				return err
			}

			path := identity.DefaultKeystorePath(state.Config.DataDir)

			if !force {
				if _, statErr := os.Stat(path); statErr == nil {
					return fmt.Errorf("a keystore already exists at %s: pass --force to overwrite it", path)
				} else if !errors.Is(statErr, os.ErrNotExist) {
					return fmt.Errorf("check for an existing keystore at %s: %w", path, statErr)
				}
			}

			passphrase, err := resolvePassphrase(cmd, true)
			if err != nil {
				return err
			}

			id, err := identity.Generate()
			if err != nil {
				return fmt.Errorf("generate identity: %w", err)
			}

			if err := identity.SaveKeystore(path, id, passphrase); err != nil {
				return fmt.Errorf("save keystore: %w", err)
			}

			return writeIdentityInfo(cmd, identityInfo{
				Address:      id.Addr.String(),
				NodeID:       id.ID.String(),
				PublicKey:    hex.EncodeToString(id.Public),
				KeystorePath: path,
			}, asJSON)
		},
	}

	cmd.Flags().BoolVar(&force, "force", false, "overwrite an existing keystore")
	cmd.Flags().BoolVar(&asJSON, "json", false, "output machine-readable JSON")

	return cmd
}

// newIdentityShowCmd creates `geektalk identity show`.
func newIdentityShowCmd() *cobra.Command {
	var asJSON bool

	cmd := &cobra.Command{
		Use:   "show",
		Short: "Show the address, node ID and public key of the stored identity.",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			state, err := stateFrom(cmd)
			if err != nil {
				return err
			}

			path := identity.DefaultKeystorePath(state.Config.DataDir)

			if _, statErr := os.Stat(path); statErr != nil {
				if errors.Is(statErr, os.ErrNotExist) {
					return fmt.Errorf("no keystore found at %s: run 'geektalk identity new' first", path)
				}
				return fmt.Errorf("check the keystore at %s: %w", path, statErr)
			}

			passphrase, err := resolvePassphrase(cmd, false)
			if err != nil {
				return err
			}

			id, err := identity.LoadKeystore(path, passphrase)
			if err != nil {
				return fmt.Errorf("load keystore at %s: %w", path, err)
			}

			return writeIdentityInfo(cmd, identityInfo{
				Address:      id.Addr.String(),
				NodeID:       id.ID.String(),
				PublicKey:    hex.EncodeToString(id.Public),
				KeystorePath: path,
			}, asJSON)
		},
	}

	cmd.Flags().BoolVar(&asJSON, "json", false, "output machine-readable JSON")

	return cmd
}

// verifyInfo is the result of `geektalk identity verify`.
type verifyInfo struct {
	Address string `json:"address"`
	NodeID  string `json:"node_id"`
	Valid   bool   `json:"valid"`
}

// newIdentityVerifyCmd creates `geektalk identity verify <address>`.
func newIdentityVerifyCmd() *cobra.Command {
	var asJSON bool

	cmd := &cobra.Command{
		Use:   "verify <address>",
		Short: "Check that an address is well formed and print its node ID.",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			nodeID, err := identity.ParseAddress(args[0])
			if err != nil {
				return fmt.Errorf("invalid address %q: %w", args[0], err)
			}

			canonical := identity.AddressFromNodeID(nodeID).String()
			info := verifyInfo{
				Address: canonical,
				NodeID:  nodeID.String(),
				Valid:   true,
			}

			if asJSON {
				encoded, err := json.Marshal(info)
				if err != nil {
					return fmt.Errorf("encode JSON output: %w", err)
				}
				_, err = fmt.Fprintln(cmd.OutOrStdout(), string(encoded))
				return err
			}

			if _, err := fmt.Fprintf(
				cmd.OutOrStdout(),
				"address:  %s\nnode_id:  %s\nvalid:    %t\n",
				info.Address, info.NodeID, info.Valid,
			); err != nil {
				return err
			}

			return nil
		},
	}

	cmd.Flags().BoolVar(&asJSON, "json", false, "output machine-readable JSON")

	return cmd
}

// writeIdentityInfo prints info in either JSON or human-readable form.
func writeIdentityInfo(cmd *cobra.Command, info identityInfo, asJSON bool) error {
	if asJSON {
		encoded, err := json.Marshal(info)
		if err != nil {
			return fmt.Errorf("encode JSON output: %w", err)
		}
		_, err = fmt.Fprintln(cmd.OutOrStdout(), string(encoded))
		return err
	}

	_, err := fmt.Fprintf(
		cmd.OutOrStdout(),
		"address:       %s\nnode_id:       %s\npublic_key:    %s\nkeystore_path: %s\n",
		info.Address, info.NodeID, info.PublicKey, info.KeystorePath,
	)
	return err
}

// resolvePassphrase resolves a passphrase without ever taking it from a CLI
// flag. Order: the GEEKTALK_PASSPHRASE environment variable, then an
// interactive terminal prompt with echo disabled, then a single line read from
// the command's input so pipes and tests work.
func resolvePassphrase(cmd *cobra.Command, confirm bool) (string, error) {
	if value := os.Getenv(passphraseEnv); value != "" {
		return value, nil
	}

	if file, ok := cmd.InOrStdin().(*os.File); ok && term.IsTerminal(int(file.Fd())) {
		return readPassphraseTerminal(cmd, file, confirm)
	}

	return readPassphraseStdin(cmd)
}

// readPassphraseTerminal prompts on the command's error stream with terminal
// echo disabled, so the passphrase never appears on screen.
func readPassphraseTerminal(cmd *cobra.Command, file *os.File, confirm bool) (string, error) {
	if _, err := fmt.Fprint(cmd.ErrOrStderr(), "Passphrase: "); err != nil {
		return "", err
	}

	first, err := term.ReadPassword(int(file.Fd()))
	defer clear(first)
	if _, werr := fmt.Fprintln(cmd.ErrOrStderr()); werr != nil {
		return "", werr
	}
	if err != nil {
		return "", fmt.Errorf("read passphrase: %w", err)
	}

	if len(first) == 0 {
		return "", errors.New("passphrase must not be empty")
	}

	if !confirm {
		return string(first), nil
	}

	if _, err := fmt.Fprint(cmd.ErrOrStderr(), "Confirm passphrase: "); err != nil {
		return "", err
	}

	second, err := term.ReadPassword(int(file.Fd()))
	defer clear(second)
	if _, werr := fmt.Fprintln(cmd.ErrOrStderr()); werr != nil {
		return "", werr
	}
	if err != nil {
		return "", fmt.Errorf("read passphrase confirmation: %w", err)
	}

	if string(first) != string(second) {
		return "", errors.New("passphrases do not match")
	}

	return string(first), nil
}

// readPassphraseStdin reads a single passphrase line from the command's input
// stream. Non-TTY input is never confirmed, so a piped passphrase works without
// a terminal: echo "secret" | geektalk identity new.
func readPassphraseStdin(cmd *cobra.Command) (string, error) {
	passphrase, err := readPassphraseLine(bufio.NewReader(cmd.InOrStdin()))
	if err != nil {
		return "", err
	}
	if passphrase == "" {
		return "", errors.New("passphrase must not be empty")
	}

	return passphrase, nil
}

// readPassphraseLine reads one line and trims the trailing newline. A last line
// without a trailing newline is returned with its content; any error other than
// io.EOF is returned even when part of a line was read.
func readPassphraseLine(reader *bufio.Reader) (string, error) {
	line, err := reader.ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return "", fmt.Errorf("read passphrase: %w", err)
	}
	if line == "" && err != nil {
		return "", fmt.Errorf("read passphrase: %w", err)
	}

	return strings.TrimRight(line, "\r\n"), nil
}
