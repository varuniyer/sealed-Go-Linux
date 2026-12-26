// Package imapclient sends IMAP4rev1 commands (RFC 3501) over a connection, one at a time.
package imapclient

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"strings"
)

// A Session is a connection whose greeting the server sent.
type Session struct {
	reader *bufio.Reader
	writer io.Writer
}

// Open reads the server's greeting.
func Open(connection io.ReadWriter) (Session, error) {
	session := Session{bufio.NewReader(connection), connection}
	greeting, err := session.reader.ReadString('\n')
	if err == nil && !strings.HasPrefix(greeting, "* OK") {
		err = errors.New("the IMAP server greeted with " + strings.TrimSpace(greeting))
	}
	return session, err
}

// Login logs the user in, whose name and password go as quoted strings.
func (s Session) Login(user, password string) error {
	quote := strings.NewReplacer(`\`, `\\`, `"`, `\"`)
	_, err := s.Run(`LOGIN "`+quote.Replace(user)+`" "`+quote.Replace(password)+`"`, nil)
	return err
}

// Run sends the command, with literal as its last argument where one is given, and returns the untagged lines of
// the answer. It fails unless the server answers OK.
func (s Session) Run(command string, literal []byte) ([]string, error) {
	if literal != nil {
		command += fmt.Sprintf(" {%d}", len(literal))
	}
	// Each answer is read before the next command goes out, so one tag serves every command.
	if _, err := io.WriteString(s.writer, "a "+command+"\r\n"); err != nil {
		return nil, err
	}
	var untagged []string
	for {
		line, err := s.reader.ReadString('\n')
		if err != nil {
			return nil, err
		}
		line = strings.TrimRight(line, "\r\n")
		switch {
		case literal != nil && strings.HasPrefix(line, "+"):
			if _, err := s.writer.Write(append(literal, '\r', '\n')); err != nil {
				return nil, err
			}
		case strings.HasPrefix(line, "a OK"):
			return untagged, nil
		case strings.HasPrefix(line, "a "):
			return nil, errors.New("the IMAP server answered " + strings.Fields(command)[0] + " with " + line[2:])
		default:
			untagged = append(untagged, line)
		}
	}
}
