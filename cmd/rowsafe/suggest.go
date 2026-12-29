package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/rowsafe/rowsafe/client"
	"github.com/rowsafe/rowsafe/protocol"
)

// rowsafe suggest: tell Rowsafe about a feature it doesn't have. It goes
// to the account's control plane, privately. Without an account nothing is
// sent: the answer says where to open a public issue instead.
func suggestCmd(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("suggest", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	var s protocol.Suggestion
	fs.StringVar(&s.Missing, "missing", "", "what Rowsafe should do that it doesn't")
	fs.StringVar(&s.Goal, "goal", "", "what you were trying to get done")
	fs.StringVar(&s.Workaround, "workaround", "", "what you did instead")
	fs.StringVar(&s.Area, "area", "", "one of "+strings.Join(protocol.SuggestionAreas, ", "))
	fs.StringVar(&s.Engine, "engine", "", "the database engine it is about, e.g. postgresql")
	yes := fs.Bool("yes", false, "send it without asking")
	asJSON := fs.Bool("json", false, "print JSON")
	var title []string
	for len(args) > 0 {
		if err := fs.Parse(args); err != nil {
			return flagError(err)
		}
		if args = fs.Args(); len(args) > 0 {
			title, args = append(title, args[0]), args[1:]
		}
	}
	s.Title = strings.Join(title, " ")
	s.Clean()
	if err := s.Validate(); err != nil {
		return usageError{err}
	}
	cfg, err := loadConfig()
	if err != nil || cfg.APIKey == "local" {
		return fmt.Errorf("nothing was sent: this needs a Rowsafe account (`rowsafe login`). Without one, open a public issue, "+
			"with no names, addresses or secrets in it: %s", protocol.PublicIssueURL)
	}
	if !*yes {
		fmt.Fprintf(os.Stderr, "This goes privately to Rowsafe:\n\n  %s\n  %s\n", s.Title, strings.ReplaceAll(s.Missing, "\n", "\n  "))
		for _, f := range []struct{ name, v string }{{"Goal", s.Goal}, {"Workaround", s.Workaround}, {"Engine", s.Engine}} {
			if f.v != "" {
				fmt.Fprintf(os.Stderr, "  %s: %s\n", f.name, strings.ReplaceAll(f.v, "\n", "\n  "))
			}
		}
		fmt.Fprintln(os.Stderr)
	}
	if err := confirmChange(*yes, "Send it?"); err != nil {
		return err
	}
	r, err := client.New(cfg.URL, cfg.APIKey).Suggest(ctx, s)
	if err != nil {
		return err
	}
	if *asJSON {
		return printJSON(r)
	}
	fmt.Println("Sent. Thank you.")
	switch {
	case r.Status == protocol.SuggestionShipped:
		fmt.Println("Rowsafe has this now: a newer version may already do it.")
	case r.Status == protocol.SuggestionPlanned:
		fmt.Println("It is planned already.")
	case r.Status == protocol.SuggestionDeclined:
		fmt.Println("Rowsafe doesn't plan to do this.")
	case r.Known:
		fmt.Println("Others asked for it too.")
	}
	if r.Note != "" {
		fmt.Println(r.Note)
	}
	if r.IssueURL != "" {
		fmt.Println("Follow it: " + r.IssueURL)
	}
	if r.Status == protocol.SuggestionNew || r.Status == protocol.SuggestionPlanned {
		fmt.Println("The agent and this CLI are open source. To add it yourself: " + protocol.ContributingURL)
	}
	return nil
}
