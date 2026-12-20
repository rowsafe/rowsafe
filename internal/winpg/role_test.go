package winpg

import (
	"os"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
)

func TestVerifier(t *testing.T) {
	salt := []byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15}
	got, err := scramVerifier("pencil", salt, 4096)
	want := "SCRAM-SHA-256$4096:AAECAwQFBgcICQoLDA0ODw==$zHCdol2044/ZyWzPLi7oxApCkamKw9Z+E4U/QApd/5Y=:dd5peBOitVnLNFu7VmwP+HiDaaw4OUCv396eVCWhYiE="
	if err != nil || got != want {
		t.Errorf("scram: %s %v", got, err)
	}
	if v, _ := Verifier("md5", "pencil"); v != "md58ce73c93dff0c473ac9b72a564247e7e" {
		t.Errorf("md5: %s", v)
	}
	a, _ := Verifier("scram-sha-256", "pencil")
	b, _ := Verifier("scram-sha-256", "pencil")
	if a == b || !strings.HasPrefix(a, "SCRAM-SHA-256$4096:") || strings.Contains(a, "pencil") {
		t.Errorf("random salt: %s %s", a, b)
	}
	pw, err := NewPassword()
	if err != nil || len(pw) != 43 || strings.ContainsAny(pw, "'\\\" +/=") {
		t.Errorf("password %q %v", pw, err)
	}
}

// The EDB installer's pg_hba.conf lets every role in from 127.0.0.1 with a
// password, replication included.
func TestLetsIn(t *testing.T) {
	edb := []HBARule{
		{Line: 1, Type: "host", Database: []string{"all"}, User: []string{"all"}, Address: "127.0.0.1", Netmask: "255.255.255.255", Method: "scram-sha-256"},
		{Line: 2, Type: "host", Database: []string{"all"}, User: []string{"all"}, Address: "::1", Netmask: "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", Method: "scram-sha-256"},
		{Line: 3, Type: "host", Database: []string{"replication"}, User: []string{"all"}, Address: "127.0.0.1", Netmask: "255.255.255.255", Method: "scram-sha-256"},
	}
	if !LetsIn(edb, "postgres") || !LetsIn(edb, "replication") {
		t.Error("EDB defaults")
	}
	noRepl := edb[:2]
	if !LetsIn(noRepl, "postgres") || LetsIn(noRepl, "replication") {
		t.Error("without a replication line")
	}
	reject := append([]HBARule{{Line: 1, Type: "hostssl", Database: []string{"all"}, User: []string{"rowsafe"}, Address: "0.0.0.0", Netmask: "0.0.0.0", Method: "reject"}}, edb...)
	if LetsIn(reject, "postgres") {
		t.Error("a reject first")
	}
	other := []HBARule{
		{Type: "local", Database: []string{"all"}, User: []string{"all"}, Method: "trust"},
		{Type: "host", Database: []string{"all"}, User: []string{"app"}, Address: "127.0.0.1", Netmask: "255.255.255.255", Method: "md5"},
		{Type: "host", Database: []string{"shop"}, User: []string{"all"}, Address: "127.0.0.1", Netmask: "255.255.255.255", Method: "md5"},
		{Type: "host", Database: []string{"all"}, User: []string{"all"}, Address: "10.0.0.0", Netmask: "255.0.0.0", Method: "md5"},
		{Type: "host", Database: []string{"all"}, User: []string{"all"}, Address: "", Netmask: "", Method: "md5", Error: "bad"},
	}
	if LetsIn(other, "postgres") || LetsIn(other, "replication") {
		t.Error("nothing for rowsafe")
	}
	wide := []HBARule{{Type: "host", Database: []string{"all", "replication"}, User: []string{"all"}, Address: "127.0.0.0", Netmask: "255.0.0.0", Method: "password"},
		{Type: "host", Database: []string{"all"}, User: []string{"all"}, Address: "samehost", Method: "sspi"}}
	if !LetsIn(wide, "postgres") || !LetsIn(wide, "replication") {
		t.Error("127.0.0.0/8")
	}
	if LetsIn(wide[1:], "postgres") {
		t.Error("sspi isn't a password")
	}
}

func TestHBALines(t *testing.T) {
	if HBALines(false, false, "md5") != nil {
		t.Error("nothing to add")
	}
	lines := HBALines(true, true, "scram-sha-256")
	if len(lines) != 3 || !strings.Contains(lines[1], "replication") || !strings.HasSuffix(lines[2], "scram-sha-256") || !strings.Contains(lines[2], "127.0.0.1/32") {
		t.Errorf("%q", lines)
	}
	crlf := []byte("# TYPE DATABASE USER ADDRESS METHOD\r\nhost all all 127.0.0.1/32 scram-sha-256\r\n")
	got := string(WithHBALines(crlf, HBALines(true, false, "md5")))
	if !strings.HasPrefix(got, "# Rowsafe") || !strings.HasSuffix(got, string(crlf)) || strings.Count(got, "\r\n") != strings.Count(got, "\n") {
		t.Errorf("%q", got)
	}
	if string(WithHBALines(crlf, nil)) != string(crlf) {
		t.Error("unchanged")
	}
}

func TestRolePlanChanges(t *testing.T) {
	p := RolePlan{HBAFile: `C:\pg\data\pg_hba.conf`, AddHBA: HBALines(true, false, "md5")}
	c := p.Changes()
	if len(c) != 2 || !strings.Contains(c[0], "create the PostgreSQL role rowsafe") || !strings.Contains(c[1], "add 2 lines") {
		t.Errorf("%q", c)
	}
	p = RolePlan{Role: RoleState{Exists: true}}
	if c := p.Changes(); len(c) != 1 || !strings.Contains(c[0], "new random password") {
		t.Errorf("%q", c)
	}
}

// PlanRole only reads (ROWSAFE_TEST_DATABASE_URL: a PostgreSQL to read).
func TestPlanRoleIntegration(t *testing.T) {
	url := os.Getenv("ROWSAFE_TEST_DATABASE_URL")
	if url == "" {
		t.Skip("ROWSAFE_TEST_DATABASE_URL not set")
	}
	conn, err := pgx.Connect(t.Context(), url)
	if err != nil {
		t.Skip(err)
	}
	defer conn.Close(t.Context())
	p, err := PlanRole(t.Context(), conn)
	if err != nil {
		t.Fatal(err)
	}
	if p.HBAFile == "" || (p.Method != "scram-sha-256" && p.Method != "md5") || len(p.Changes()) == 0 {
		t.Errorf("%+v", p)
	}
	r, err := PlanRemove(t.Context(), conn)
	if err != nil || r.HBAFile != p.HBAFile {
		t.Errorf("%+v %v", r, err)
	}
}

func TestWithoutHBALines(t *testing.T) {
	orig := []byte("# TYPE DATABASE USER ADDRESS METHOD\r\nhost all all 127.0.0.1/32 scram-sha-256\r\n")
	added := WithHBALines(orig, HBALines(true, true, "scram-sha-256"))
	got, ok := WithoutHBALines(added)
	if !ok || string(got) != string(orig) {
		t.Errorf("%v %q", ok, got)
	}
	if _, ok := WithoutHBALines(orig); ok {
		t.Error("removed from a file without them")
	}
	// A line the person added after ours stays.
	mixed := append(WithHBALines([]byte("host all app 10.0.0.0/8 md5\n"), HBALines(false, true, "md5")), []byte("host all rowsafe 127.0.0.1/32 trust\n")...)
	got, _ = WithoutHBALines(mixed)
	if string(got) != "host all app 10.0.0.0/8 md5\nhost all rowsafe 127.0.0.1/32 trust\n" {
		t.Errorf("%q", got)
	}
	p := RemovePlan{Slot: true, Role: true, HBALines: true, HBAFile: "pg_hba.conf"}
	if c := p.Changes(); len(c) != 3 || !strings.Contains(c[0], "replication slot rowsafe") {
		t.Errorf("%q", c)
	}
}
