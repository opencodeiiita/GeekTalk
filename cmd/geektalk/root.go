package main

import (
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"

	"github.com/opencodeiiita/GeekTalk/internal/config"
	"github.com/spf13/cobra"
)

var (
	configPath string
	dataDir    string
	logLevel   string
)

// newRootCmd creates the root GeekTalk command.
func newRootCmd() *cobra.Command {
	defaults := config.Default()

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
		if rootCmd.PersistentFlags().Changed("data-dir") {
			cfg.DataDir = dataDir
		}

		if rootCmd.PersistentFlags().Changed("log-level") {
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
				os.Stderr,
				&slog.HandlerOptions{
					Level: level,
				},
			),
		)

		// Make this the application's default logger.
		slog.SetDefault(logger)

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
