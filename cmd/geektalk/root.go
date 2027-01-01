package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"path/filepath"
	"strings"

	"github.com/opencodeiiita/GeekTalk/internal/config"
	"github.com/spf13/cobra"
)

// appState is the resolved configuration shared with every subcommand. It is
// stored on the command context by the root command's PersistentPreRunE so that
// no package-level flag variables are needed and repeated newRootCmd calls in
// tests stay independent.
type appState struct {
	Config config.Config
}

// appStateKey is the context key used to carry appState down the command tree.
type appStateKey struct{}

// stateFrom returns the resolved application state attached to cmd.
func stateFrom(cmd *cobra.Command) (appState, error) {
	state, ok := cmd.Context().Value(appStateKey{}).(appState)
	if !ok {
		return appState{}, errors.New("geektalk: configuration was not initialised")
	}
	return state, nil
}

// newRootCmd creates the root GeekTalk command.
func newRootCmd() *cobra.Command {
	defaults := config.Default()

	var (
		configPath string
		dataDir    string
		logLevel   string
	)

	rootCmd := &cobra.Command{
		Use:           "geektalk",
		Short:         "A serverless, end-to-end encrypted terminal chat.",
		SilenceUsage:  true,
		SilenceErrors: true,

		RunE: func(cmd *cobra.Command, args []string) error {
			return cmd.Help()
		},
	}

	// Load configuration before executing any command.
	rootCmd.PersistentPreRunE = func(cmd *cobra.Command, args []string) error {
		cfg, err := config.Load(configPath)
		if err != nil {
			return err
		}

		// Explicit CLI flags take priority over config values.
		if cmd.Flags().Changed("data-dir") {
			cfg.DataDir = dataDir
		}

		if cmd.Flags().Changed("log-level") {
			cfg.LogLevel = logLevel
		}

		// Convert the configured log level.
		level, err := parseLogLevel(cfg.LogLevel)
		if err != nil {
			return err
		}

		// Create a text logger that writes to stderr.
		logger := slog.New(
			slog.NewTextHandler(
				cmd.ErrOrStderr(),
				&slog.HandlerOptions{
					Level: level,
				},
			),
		)

		// Make this the application's default logger.
		slog.SetDefault(logger)

		// Hand the resolved configuration to the subcommands.
		cmd.SetContext(context.WithValue(cmd.Context(), appStateKey{}, appState{Config: cfg}))

		return nil
	}

	// Global flags available to all subcommands.
	rootCmd.PersistentFlags().StringVar(
		&configPath,
		"config",
		filepath.Join(defaults.DataDir, "config.json"),
		"Path to the config file",
	)

	rootCmd.PersistentFlags().StringVar(
		&dataDir,
		"data-dir",
		defaults.DataDir,
		"Directory where GeekTalk stores its data",
	)

	rootCmd.PersistentFlags().StringVar(
		&logLevel,
		"log-level",
		defaults.LogLevel,
		"Logging level (debug, info, warn, error)",
	)

	rootCmd.AddCommand(newIdentityCmd())

	addStubCommands(rootCmd)

	return rootCmd
}

// parseLogLevel converts a string into a slog logging level.
func parseLogLevel(value string) (slog.Level, error) {
	switch strings.ToLower(value) {
	case "debug":
		return slog.LevelDebug, nil
	case "info":
		return slog.LevelInfo, nil
	case "warn":
		return slog.LevelWarn, nil
	case "error":
		return slog.LevelError, nil
	default:
		return 0, fmt.Errorf(
			"invalid log level %q: expected debug, info, warn, or error",
			value,
		)
	}
}
