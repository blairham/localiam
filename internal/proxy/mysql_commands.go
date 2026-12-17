// SPDX-FileCopyrightText: 2026 Blair Hamilton
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net"
	"regexp"
	"strings"
)

// The commands the proxy looks at; every other one passes untouched.
const (
	myComQuery       = 0x03
	myComChangeUser  = 0x11
	myComStmtPrepare = 0x16

	// myMaxRewrite bounds the statements that are read whole to be rewritten.
	// A CREATE USER is a few hundred bytes; a 64 MiB INSERT is streamed.
	myMaxRewrite = 1 << 20
)

// myCommands carries a logged-in client's packets to the backend.
//
// It reads their framing, unlike the other direction, for two reasons: RDS's
// CREATE USER statement names a plugin no other MySQL has (rewriteAWSPlugin),
// and COM_CHANGE_USER must not reach the Unix socket.
type myCommands struct {
	client, backend net.Conn
	osUser          string
	overSocket      bool
}

var errMyChangeUser = errors.New("the client asked for COM_CHANGE_USER")

// forward copies packets until the client goes.
func (c *myCommands) forward() error {
	src := bufio.NewReaderSize(c.client, 32<<10)
	buf := make([]byte, 0, 32<<10)
	// streaming is set by a packet after which sequence number 0 is not a new
	// command: LOAD DATA LOCAL's file wraps around it. The file ends with an
	// empty packet.
	streaming := false
	for {
		n, seq, command, err := peekPacket(src, streaming)
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
		streaming = seq == 0xff && n > 0

		if command == myComChangeUser && c.overSocket {
			return c.refuseChangeUser()
		}
		if n > myMaxRewrite {
			if _, err = io.CopyN(c.backend, src, int64(n)+4); err != nil {
				return err
			}
			continue
		}
		if buf, err = c.copyPacket(src, buf[:0], n, command); err != nil {
			return err
		}
	}
}

// copyPacket copies one packet of n bytes whole, rewritten if it is a
// statement. buf is its buffer, which it returns for the next.
func (c *myCommands) copyPacket(src io.Reader, buf []byte, n int, command byte) ([]byte, error) {
	buf = append(buf, make([]byte, n+4)...)
	if _, err := io.ReadFull(src, buf); err != nil {
		return buf, err
	}
	out := buf
	if command == myComQuery || command == myComStmtPrepare {
		out = c.rewrite(buf)
	}
	_, err := c.backend.Write(out)
	return buf, err
}

// rewrite rewrites a COM_QUERY or COM_STMT_PREPARE packet's statement, with
// rewriteAWSPlugin.
func (c *myCommands) rewrite(pkt []byte) []byte {
	if !awsPluginPattern.Match(pkt) {
		return pkt
	}
	sql, changed := rewriteAWSPlugin(string(pkt[5:]), c.osUser)
	if !changed {
		return pkt
	}
	n := len(sql) + 1
	return append([]byte{byte(n), byte(n >> 8), byte(n >> 16), pkt[3], pkt[4]}, sql...)
}

// peekPacket reads the next packet's length and sequence number, and its
// command byte if it starts a command (zero if not), leaving it all unread.
func peekPacket(src *bufio.Reader, streaming bool) (n int, seq, command byte, err error) {
	head, err := src.Peek(4)
	if err != nil {
		return 0, 0, 0, err
	}
	n = int(head[0]) | int(head[1])<<8 | int(head[2])<<16
	seq = head[3]
	if seq == 0 && !streaming && n > 0 {
		first, err := src.Peek(5)
		if err != nil {
			return 0, 0, 0, err
		}
		command = first[4]
	}
	return n, seq, command, nil
}

// refuseChangeUser answers COM_CHANGE_USER itself and ends the session.
//
// 🚨 It is a login inside a session: the backend would check the new account
// against the same Unix socket, and auth_socket would let the PROXY in as any
// IAM account, with no token asked of the client. MySQL also ends a session
// whose COM_CHANGE_USER fails. Pools that reset a connection use
// COM_RESET_CONNECTION, which is not this.
func (c *myCommands) refuseChangeUser() error {
	client := &myConn{Conn: c.client, seq: 1}
	if err := client.writePacket(myErrPacket(myErrNotSupported, myStateSyntax,
		"localiam: changing user on an open connection is not supported; open a new one")); err != nil {
		return err
	}
	return errMyChangeUser
}

// awsPlugin is RDS's IAM authentication plugin. Only Amazon's MySQL has it.
const awsPlugin = "AWSAuthenticationPlugin"

// awsPluginPattern spares every other statement the tokenizer.
var awsPluginPattern = regexp.MustCompile("(?i)" + awsPlugin)

// rewriteAWSPlugin rewrites the statement AWS documents for an IAM user,
//
//	CREATE USER jane IDENTIFIED WITH AWSAuthenticationPlugin AS 'RDS'
//
// to create the account this proxy can log in as instead, one auth_socket
// admits osUser to. A stock MySQL cannot be taught the name: it is compiled
// into the plugin's library. It reports whether the statement changed; only
// CREATE USER and ALTER USER do, outside strings and comments.
func rewriteAWSPlugin(sql, osUser string) (string, bool) {
	var out strings.Builder
	copied := 0
	var stmt []sqlToken
	end := func() {
		for _, t := range awsPluginClauses(stmt) {
			out.WriteString(sql[copied:t[0].start])
			fmt.Fprintf(&out, "auth_socket AS '%s'", osUser)
			copied = t[2].end
		}
	}
	for pos := 0; ; {
		t, ok := nextSQLToken(sql, pos)
		if !ok {
			break
		}
		pos = t.end
		if t.text == ";" {
			end()
			stmt = stmt[:0]
			continue
		}
		stmt = append(stmt, t)
	}
	end()
	if copied == 0 {
		return sql, false
	}
	out.WriteString(sql[copied:])
	return out.String(), true
}

// awsPluginClauses are the "AWSAuthenticationPlugin AS 'RDS'" in one
// statement's tokens, if it is a CREATE USER or ALTER USER.
func awsPluginClauses(stmt []sqlToken) [][]sqlToken {
	if len(stmt) < 2 || !stmt[0].is("CREATE") && !stmt[0].is("ALTER") || !stmt[1].is("USER") {
		return nil
	}
	var out [][]sqlToken
	for i := 2; i+4 < len(stmt); i++ {
		t := stmt[i:]
		if t[0].is("IDENTIFIED") && t[1].is("WITH") && strings.EqualFold(t[2].name(), awsPlugin) &&
			t[3].is("AS") && t[4].quoted && t[4].name() == "RDS" {
			out = append(out, t[2:5])
		}
	}
	return out
}

// sqlToken is a word, a quoted string or identifier, or a single other byte.
type sqlToken struct {
	text       string
	start, end int
	quoted     bool
}

// is reports whether the token is the keyword kw.
func (t sqlToken) is(kw string) bool { return !t.quoted && strings.EqualFold(t.text, kw) }

// name is the token without its quotes. Escapes are left as written: no name
// compared here has any.
func (t sqlToken) name() string {
	if t.quoted && len(t.text) >= 2 {
		return t.text[1 : len(t.text)-1]
	}
	return t.text
}

// nextSQLToken reads the token at or after pos, past spaces and comments.
func nextSQLToken(sql string, pos int) (sqlToken, bool) {
	for pos < len(sql) {
		rest := sql[pos:]
		switch {
		case strings.IndexByte(" \t\r\n\f\v", rest[0]) >= 0:
			pos++
		case rest[0] == '#', strings.HasPrefix(rest, "-- "), strings.HasPrefix(rest, "--\n"), strings.HasPrefix(rest, "--\t"):
			pos += lenThrough(rest, "\n")
		case strings.HasPrefix(rest, "/*"):
			pos += 2 + lenThrough(rest[2:], "*/")
		case rest[0] == '\'', rest[0] == '"', rest[0] == '`':
			end := pos + quotedLen(rest)
			return sqlToken{text: sql[pos:end], start: pos, end: end, quoted: true}, true
		default:
			end := pos + 1
			for isWordByte(rest[0]) && end < len(sql) && isWordByte(sql[end]) {
				end++
			}
			return sqlToken{text: sql[pos:end], start: pos, end: end}, true
		}
	}
	return sqlToken{}, false
}

func isWordByte(b byte) bool {
	return b == '_' || b == '$' || b >= 0x80 ||
		'0' <= b && b <= '9' || 'a' <= b && b <= 'z' || 'A' <= b && b <= 'Z'
}

// lenThrough is the length of s up to and including sep, or all of it.
func lenThrough(s, sep string) int {
	if i := strings.Index(s, sep); i >= 0 {
		return i + len(sep)
	}
	return len(s)
}

// quotedLen is the length of the quoted token s starts with. A doubled quote
// inside it reads as the end of one token and the start of another, which no
// comparison here can tell from one.
func quotedLen(s string) int {
	for i := 1; i < len(s); i++ {
		switch {
		case s[i] == '\\' && s[0] != '`':
			i++
		case s[i] == s[0]:
			return i + 1
		}
	}
	return len(s)
}
