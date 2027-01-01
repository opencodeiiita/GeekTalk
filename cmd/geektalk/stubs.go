package main

import (
	"fmt"

	"github.com/spf13/cobra"
)

// newStubCommand creates a placeholder command.
func newStubCommand(name, description string) *cobra.Command {
	return &cobra.Command{
		Use:   name,
		Short: description,
		RunE: func(cmd *cobra.Command, args []string) error {
			return fmt.Errorf("%s: not implemented yet", cmd.Name())
		},
	}
}

// addStubCommands registers all placeholder commands.
func addStubCommands(rootCmd *cobra.Command) {
	rootCmd.AddCommand(
		newStubCommand("start", "Start the GeekTalk node."),
		newStubCommand("chat", "Start an interactive chat."),
		newStubCommand("dm", "Send a direct message."),
		newStubCommand("peers", "List connected peers."),
		newStubCommand("history", "View message history."),
	)
}
