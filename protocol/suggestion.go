package protocol

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// Suggestions: an AI agent (or a person) that needed something Rowsafe
// doesn't do yet tells the people who make it.
//
//	POST /v1/suggestions   Suggestion -> SuggestionReceipt
//
// A suggestion goes to Rowsafe privately, never to a public page: it may
// name things in the customer's setup. Text that looks like it holds a
// password, a key or a connection string is refused, here and again by the
// control plane.

// SuggestionsPath is where suggestions go.
const SuggestionsPath = "/v1/suggestions"

// Where Rowsafe's open source part takes public ideas and pull requests.
const (
	PublicIssueURL  = "https://github.com/rowsafe/rowsafe/issues/new?template=missing-feature.yml"
	ContributingURL = "https://github.com/rowsafe/rowsafe/blob/main/AGENTS.md"
)

// Areas of a suggestion, so similar ones meet.
var SuggestionAreas = []string{"backups", "restore", "health", "alerts", "guard", "security", "cloud", "migration", "cli", "docs", "other"}

// Suggestion is something Rowsafe can't do yet.
type Suggestion struct {
	// Title names the missing feature ("Restore a server's folders on
	// another server").
	Title string `json:"title"`
	// Missing is what Rowsafe should do, and what it did instead.
	Missing string `json:"missing"`
	// Goal is what the agent or person was trying to get done.
	Goal string `json:"goal,omitempty"`
	// Workaround is what they did instead, if anything.
	Workaround string `json:"workaround,omitempty"`
	// Area is one of SuggestionAreas; "" is other.
	Area string `json:"area,omitempty"`
	// Engine is the database engine it is about, if one.
	Engine string `json:"engine,omitempty"`
}

// Statuses of what was suggested.
const (
	SuggestionNew      = "new"
	SuggestionPlanned  = "planned"
	SuggestionShipped  = "shipped"
	SuggestionDeclined = "declined"
)

// SuggestionReceipt answers a suggestion.
type SuggestionReceipt struct {
	ID        string    `json:"id"`
	CreatedAt time.Time `json:"created_at"`
	// Known: Rowsafe had heard about this before.
	Known bool `json:"known"`
	// Status is where it stands (SuggestionNew, ...).
	Status string `json:"status"`
	// IssueURL is the public GitHub issue about it, once there is one.
	IssueURL string `json:"issue_url,omitempty"`
	// Note is Rowsafe's answer, for example how to do it today.
	Note string `json:"note,omitempty"`
}

const (
	suggestionTitleMax = 120
	suggestionTextMax  = 2000
)

// secretPatterns are the shapes of credentials a suggestion must not hold.
var secretPatterns = []*regexp.Regexp{
	regexp.MustCompile(`(?i)[a-z][a-z0-9+.-]*://[^\s/@]*:[^\s/@]+@`),                                                                                     // scheme://user:password@host
	regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*(PRIVATE KEY|CERTIFICATE)`),                                                                                 //
	regexp.MustCompile(`\brs[a-z]_[A-Za-z0-9_-]{12,}`),                                                                                                   // Rowsafe's own keys and tokens
	regexp.MustCompile(`\b(AKIA|ASIA)[A-Z0-9]{16}\b`),                                                                                                    // AWS
	regexp.MustCompile(`\b(ghp|gho|ghs|ghu|github_pat|sk|sk-ant|xox[abprs])[-_][A-Za-z0-9_-]{16,}`),                                                      // GitHub, OpenAI, Anthropic, Slack
	regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.`),                                                                                  // a JWT
	regexp.MustCompile(`(?i)\b(pgpassword|password|passwd|pwd|passphrase|secret|secret_?access_?key|api_?key|token)["']?\s*[=:]\s*["']?[^\s"'<>*$]{6,}`), // password=...
}

// ErrSuggestionSecret refuses a suggestion that seems to hold a secret.
var ErrSuggestionSecret = errors.New("this looks like it holds a password, a key or a connection string: take it out and describe it in words, nothing was sent")

// Clean trims every field and drops control and invisible formatting
// characters (they could disguise the text where it is read), keeping line
// breaks in the long fields.
func (s *Suggestion) Clean() {
	s.Title = strings.Join(strings.Fields(cleanText(s.Title)), " ")
	s.Missing, s.Goal, s.Workaround = cleanText(s.Missing), cleanText(s.Goal), cleanText(s.Workaround)
	s.Area = strings.ToLower(strings.TrimSpace(s.Area))
	if s.Area == "" {
		s.Area = "other"
	}
	switch s.Engine = strings.ToLower(strings.TrimSpace(s.Engine)); s.Engine {
	case "": // about no engine in particular
	case "postgres", "pg":
		s.Engine = EnginePostgreSQL
	case "mongo":
		s.Engine = EngineMongoDB
	default:
		s.Engine = NormalizeEngine(s.Engine)
	}
}

func cleanText(v string) string {
	v = strings.ReplaceAll(v, "\r\n", "\n")
	return strings.TrimSpace(strings.Map(func(r rune) rune {
		switch {
		case r == '\n', r == '\t':
			return r
		case unicode.IsControl(r), unicode.Is(unicode.Cf, r), r == utf8.RuneError:
			return -1
		}
		return r
	}, v))
}

var suggestionEngine = regexp.MustCompile(`^[a-z][a-z0-9]{0,31}$`)

// Validate checks a cleaned suggestion.
func (s Suggestion) Validate() error {
	if s.Title == "" {
		return errors.New("title is required: name the missing feature in a few words")
	}
	if s.Missing == "" {
		return errors.New("missing is required: say what Rowsafe should do that it doesn't")
	}
	if utf8.RuneCountInString(s.Title) > suggestionTitleMax {
		return fmt.Errorf("title is too long: at most %d characters", suggestionTitleMax)
	}
	for _, f := range []struct{ name, v string }{{"missing", s.Missing}, {"goal", s.Goal}, {"workaround", s.Workaround}} {
		if utf8.RuneCountInString(f.v) > suggestionTextMax {
			return fmt.Errorf("%s is too long: at most %d characters", f.name, suggestionTextMax)
		}
	}
	known := false
	for _, a := range SuggestionAreas {
		known = known || a == s.Area
	}
	if !known {
		return fmt.Errorf("area must be one of %s", strings.Join(SuggestionAreas, ", "))
	}
	if s.Engine != "" && !suggestionEngine.MatchString(s.Engine) {
		return errors.New("engine must be a database engine's name, like postgresql")
	}
	for _, v := range []string{s.Title, s.Missing, s.Goal, s.Workaround} {
		for _, re := range secretPatterns {
			if re.MatchString(v) {
				return ErrSuggestionSecret
			}
		}
	}
	return nil
}
