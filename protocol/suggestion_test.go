package protocol

import (
	"errors"
	"strings"
	"testing"
)

func TestSuggestionValidate(t *testing.T) {
	ok := Suggestion{Title: " Restore a  server's folders\nelsewhere ", Missing: "There is no way\x1b[31m to do it.\u202e", Engine: "Postgres"}
	ok.Clean()
	if err := ok.Validate(); err != nil {
		t.Fatal(err)
	}
	if ok.Title != "Restore a server's folders elsewhere" || ok.Missing != "There is no way[31m to do it." || ok.Area != "other" || ok.Engine != EnginePostgreSQL {
		t.Errorf("cleaned %+v", ok)
	}
	for name, s := range map[string]Suggestion{
		"no title":   {Missing: "x"},
		"no missing": {Title: "x"},
		"long title": {Title: strings.Repeat("a", 121), Missing: "x"},
		"long text":  {Title: "x", Missing: strings.Repeat("a", 2001)},
		"area":       {Title: "x", Missing: "x", Area: "weather"},
		"engine":     {Title: "x", Missing: "x", Engine: "a b"},
	} {
		s.Clean()
		if err := s.Validate(); err == nil || errors.Is(err, ErrSuggestionSecret) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestSuggestionRefusesSecrets(t *testing.T) {
	for _, v := range []string{
		"connect with postgres://app:hunter22@db.example.com/app",
		"redis://:hunter22@db.example.com",
		"-----BEGIN OPENSSH PRIVATE KEY-----",
		"key rsk_abcdefghijklmnop1234",
		"AKIAIOSFODNN7EXAMPLE",
		"PGPASSWORD=hunter22",
		`"password": "hunter22"`,
		"ghp_abcdefghijklmnopqrstuvwxyz",
	} {
		for _, s := range []Suggestion{{Title: v, Missing: "x"}, {Title: "x", Missing: v}, {Title: "x", Missing: "x", Goal: v}, {Title: "x", Missing: "x", Workaround: v}} {
			s.Clean()
			if err := s.Validate(); !errors.Is(err, ErrSuggestionSecret) {
				t.Errorf("%+v: %v, want refused", s, err)
			}
		}
	}
	// Talking about secrets is fine.
	for _, v := range []string{
		"Rotate a database user's password on a schedule",
		"Connect with postgres://app@db.example.com/app and no password",
		"Set the API key: from a file instead of the command line",
		"password=$DB_PASSWORD should be read from the environment",
		"Report the token count, and https://example.com:8443/path works",
	} {
		s := Suggestion{Title: "x", Missing: v}
		s.Clean()
		if err := s.Validate(); err != nil {
			t.Errorf("%q: %v", v, err)
		}
	}
}
