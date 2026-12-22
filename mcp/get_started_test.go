package mcp

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/rowsafe/rowsafe/protocol"
)

// getStartedAPI is an organization with hosts/databases, cloud servers and,
// when catalog is false, no Rowsafe Cloud.
func getStartedAPI(hosts, dbs, servers int, catalog, eligible bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/org":
			_ = json.NewEncoder(w).Encode(protocol.Org{ID: "org_1", Name: "Acme", Usage: protocol.OrgUsage{Hosts: hosts, Databases: dbs}})
		case "/v1/cloud/servers":
			list := make([]map[string]any, servers)
			for i := range list {
				list[i] = map[string]any{"id": "cs_1", "name": "db"}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"servers": list})
		case "/v1/cloud/rowsafe/catalog":
			if !catalog {
				http.NotFound(w, r)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"clouds": []any{}, "trial": map[string]any{
				"days": 7, "provider": "hetzner", "size_id": "small", "size_name": "Small", "cloud": "Hetzner",
				"price_cents": 1000, "currency": "USD", "eligible": eligible}})
		default:
			http.NotFound(w, r)
		}
	})
}

func TestGetStartedEmptyOrg(t *testing.T) {
	cs := connect(t, getStartedAPI(0, 0, 0, true, true), Options{AllowWrites: true, OAuth: true, AppURL: "https://app.example.test/"}, nil)
	got, res := callText(t, cs, "get_started", nil)
	if res.IsError {
		t.Fatalf("error: %s", got)
	}
	for _, want := range []string{
		"Nothing is connected",
		InstallCommand,
		"approve it in their browser",
		"https://app.example.test/onboarding",
		"Free for 7 days on Small (Hetzner)",
		"at most $10 a month",
		"create_cloud_server",
		"3. A database at another provider",
		"https://app.example.test/move-in/new",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in:\n%s", want, got)
		}
	}
}

func TestGetStartedReadOnlyNeverOffersCreate(t *testing.T) {
	cs := connect(t, getStartedAPI(0, 0, 0, true, false), Options{OAuth: true}, nil)
	got, _ := callText(t, cs, "get_started", nil)
	if strings.Contains(got, "create_cloud_server") {
		t.Errorf("a read-only connection is offered create_cloud_server:\n%s", got)
	}
	if strings.Contains(got, "Free for") {
		t.Errorf("a used trial is offered:\n%s", got)
	}
	if !strings.Contains(got, protocol.DefaultAppURL+"/cloud/new") {
		t.Errorf("no dashboard link (default app URL):\n%s", got)
	}
}

func TestGetStartedConnectedAndNoRowsafeCloud(t *testing.T) {
	cs := connect(t, getStartedAPI(1, 2, 0, false, false), Options{OAuth: true}, nil)
	got, _ := callText(t, cs, "get_started", nil)
	if !strings.Contains(got, "Already connected: 1 server(s), 2 database(s)") {
		t.Errorf("connected org not reported:\n%s", got)
	}
	if strings.Contains(got, "Rowsafe Cloud server, with") || !strings.Contains(got, "2. A database at another provider") {
		t.Errorf("Rowsafe Cloud offered without a catalog:\n%s", got)
	}

	cs = connect(t, getStartedAPI(0, 0, 1, true, true), Options{OAuth: true}, nil)
	if got, _ := callText(t, cs, "get_started", nil); !strings.Contains(got, "Already connected") {
		t.Errorf("a Rowsafe Cloud server alone counts as connected:\n%s", got)
	}
}

func TestEmptyFleetPointsToGetStarted(t *testing.T) {
	api := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/databases", "/v1/hosts":
			_, _ = w.Write([]byte("[]"))
		case "/v1/org":
			_ = json.NewEncoder(w).Encode(protocol.Org{ID: "org_1"})
		default:
			http.NotFound(w, r)
		}
	})
	cs := connect(t, api, Options{OAuth: true, AllowWrites: true}, nil)
	if got, _ := callText(t, cs, "list_databases", nil); !strings.Contains(got, "get_started") || strings.Contains(got, "rowsafe hosts add") {
		t.Errorf("list_databases on an empty org for an OAuth app:\n%s", got)
	}
	if got, _ := callText(t, cs, "fleet_health", nil); !strings.Contains(got, "get_started") {
		t.Errorf("fleet_health on an empty org:\n%s", got)
	}
}
