package cmd

import (
	"github.com/spf13/cobra"
)

var manageCmd = &cobra.Command{
	Use:   "manage",
	Short: "An interface to manage clients",
	Long:  "This interface can manage both Waiting and Joined clients.",
	Run:   func(cmd *cobra.Command, args []string) {},
}
