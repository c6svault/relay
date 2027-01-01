package store

import (
	"reflect"
	"strings"
	"testing"
)

func TestRebind(t *testing.T) {
	query, values := rebind(`SELECT '$1', $2, $1, $2`, []any{"a", "b"})
	if query != `SELECT '$1', ?, ?, ?` || !reflect.DeepEqual(values, []any{"b", "a", "b"}) {
		t.Fatalf("rebind = %q %v", query, values)
	}
}

func TestDatabaseURLRequiresVerifiedTLS(t *testing.T) {
	remote, err := parseURL("mysql://relay:x@db.example:3306/c6s")
	if err != nil || remote.TLS == nil || remote.TLS.InsecureSkipVerify || remote.TLS.ServerName != "db.example" {
		t.Fatalf("remote database without verified TLS: %v", err)
	}
	for _, invalid := range []string{"", "postgres://a:b@db/c6s", "mysql://db/c6s", "mysql://a:b@db", "mysql://a:b@db/c6s?tls=false"} {
		if _, err := parseURL(invalid); err == nil {
			t.Errorf("accepted %q", invalid)
		}
	}
}

func TestGrantsNeverNameWhatTheRelayMustNotRead(t *testing.T) {
	grants, err := Grants("c6s", "'relay'@'%'")
	if err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{"envelope", "vault_device_keys", "identities", "_rows", "ALL"} {
		if strings.Contains(grants, forbidden) {
			t.Errorf("grants name %s", forbidden)
		}
	}
	if !strings.Contains(grants, "GRANT SELECT (id, organization_id, revision, deleted) ON c6s.vault_items TO 'relay'@'%';\n") {
		t.Error("item grant is not limited to the revision check")
	}
	if _, err := Grants("c6s; DROP", "'relay'@'%'"); err == nil {
		t.Error("accepted an invalid database name")
	}
}
