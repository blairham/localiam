// SPDX-FileCopyrightText: 2026 Blair Hamilton
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"strings"
	"testing"
)

func TestRewriteAWSPlugin(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct{ in, want string }{
		"as AWS documents it": {
			"CREATE USER jane_doe IDENTIFIED WITH AWSAuthenticationPlugin AS 'RDS';",
			"CREATE USER jane_doe IDENTIFIED WITH auth_socket AS 'mysql';",
		},
		"as Terraform's mysql_user writes it": {
			"CREATE USER 'jane'@'%' IDENTIFIED WITH 'AWSAuthenticationPlugin' AS 'RDS' REQUIRE SSL",
			"CREATE USER 'jane'@'%' IDENTIFIED WITH auth_socket AS 'mysql' REQUIRE SSL",
		},
		"lower case, a comment and a newline": {
			"/* app */ create user if not exists `jane`\n  identified with awsauthenticationplugin as \"RDS\"",
			"/* app */ create user if not exists `jane`\n  identified with auth_socket AS 'mysql'",
		},
		"two users and another account's password": {
			"CREATE USER a IDENTIFIED WITH AWSAuthenticationPlugin AS 'RDS', b IDENTIFIED BY 'x', " +
				"c IDENTIFIED WITH AWSAuthenticationPlugin AS 'RDS'",
			"CREATE USER a IDENTIFIED WITH auth_socket AS 'mysql', b IDENTIFIED BY 'x', " +
				"c IDENTIFIED WITH auth_socket AS 'mysql'",
		},
		"after another statement": {
			"CREATE DATABASE d; ALTER USER a IDENTIFIED WITH AWSAuthenticationPlugin AS 'RDS'; SELECT 1",
			"CREATE DATABASE d; ALTER USER a IDENTIFIED WITH auth_socket AS 'mysql'; SELECT 1",
		},
	} {
		if got, changed := rewriteAWSPlugin(tc.in, "mysql"); !changed || got != tc.want {
			t.Errorf("%s: got %q, %v\nwant %q", name, got, changed, tc.want)
		}
	}
	for name, in := range map[string]string{
		"a string":            `INSERT INTO m VALUES ('CREATE USER a IDENTIFIED WITH AWSAuthenticationPlugin AS ''RDS''')`,
		"a password":          `CREATE USER a IDENTIFIED BY 'x\' IDENTIFIED WITH AWSAuthenticationPlugin AS RDS'`,
		"a comment":           "CREATE USER a -- IDENTIFIED WITH AWSAuthenticationPlugin AS 'RDS'\n IDENTIFIED BY 'x'",
		"another statement":   "SELECT a IDENTIFIED WITH AWSAuthenticationPlugin AS 'RDS'",
		"another CREATE":      "CREATE ROLE r IDENTIFIED WITH AWSAuthenticationPlugin AS 'RDS'",
		"a user of that name": "CREATE USER AWSAuthenticationPlugin IDENTIFIED BY 'RDS'",
		"another auth string": "CREATE USER a IDENTIFIED WITH AWSAuthenticationPlugin AS 'OTHER'",
		"cut short":           "CREATE USER a IDENTIFIED WITH AWSAuthenticationPlugin",
		"an open quote":       "CREATE USER 'a IDENTIFIED WITH AWSAuthenticationPlugin AS RDS",
	} {
		if got, changed := rewriteAWSPlugin(in, "mysql"); changed || got != in {
			t.Errorf("%s: %q became %q", name, in, got)
		}
	}
}

// FuzzRewriteAWSPlugin: any client's SQL goes through the tokenizer. It must
// not panic, and must leave alone what does not name the plugin.
func FuzzRewriteAWSPlugin(f *testing.F) {
	for _, s := range []string{
		"CREATE USER a IDENTIFIED WITH AWSAuthenticationPlugin AS 'RDS'", "'\\", "/*", "--", "`a``", "#", "",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, sql string) {
		got, changed := rewriteAWSPlugin(sql, "mysql")
		if changed != (got != sql) {
			t.Fatalf("changed = %v for %q -> %q", changed, sql, got)
		}
		if changed && !strings.Contains(got, "auth_socket AS 'mysql'") {
			t.Fatalf("%q became %q", sql, got)
		}
	})
}
