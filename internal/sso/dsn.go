package sso

import (
	"errors"
	"net/url"
	"strings"
)

// Schema is the PostgreSQL schema of the LibreDS database Hydra keeps its
// tables in: one database to back up, and no other role to create.
const Schema = "hydra"

// HydraDSN derives Hydra's connection string from the LibreDS one (URL or
// key=value form): same database, search_path set to Schema.
func HydraDSN(dsn string) (string, error) {
	dsn = strings.TrimSpace(dsn)
	if strings.HasPrefix(dsn, "postgres://") || strings.HasPrefix(dsn, "postgresql://") {
		u, err := url.Parse(dsn)
		if err != nil {
			return "", errors.New("sso: invalid database URL")
		}
		u.Scheme = "postgres"
		q := u.Query()
		q.Set("search_path", Schema)
		u.RawQuery = q.Encode()
		return u.String(), nil
	}
	kv, err := parseKeywords(dsn)
	if err != nil {
		return "", err
	}
	u := url.URL{Scheme: "postgres", Path: "/"}
	q := url.Values{}
	for k, v := range kv {
		switch k {
		case "dbname":
			u.Path = "/" + v
		case "user":
			u.User = url.User(v)
		default:
			q.Set(k, v)
		}
	}
	if pw, ok := kv["password"]; ok && u.User != nil {
		u.User = url.UserPassword(u.User.Username(), pw)
		q.Del("password")
	}
	q.Set("search_path", Schema)
	u.RawQuery = q.Encode()
	return u.String(), nil
}

// parseKeywords reads a libpq key=value connection string.
func parseKeywords(s string) (map[string]string, error) {
	out := map[string]string{}
	for s = strings.TrimSpace(s); s != ""; s = strings.TrimSpace(s) {
		eq := strings.IndexByte(s, '=')
		if eq <= 0 {
			return nil, errors.New("sso: invalid database connection string")
		}
		key := strings.TrimSpace(s[:eq])
		s = strings.TrimLeft(s[eq+1:], " ")
		var val strings.Builder
		if strings.HasPrefix(s, "'") {
			i := 1
			for ; i < len(s); i++ {
				if s[i] == '\\' && i+1 < len(s) {
					i++
					val.WriteByte(s[i])
					continue
				}
				if s[i] == '\'' {
					break
				}
				val.WriteByte(s[i])
			}
			if i >= len(s) {
				return nil, errors.New("sso: unterminated quote in the database connection string")
			}
			s = s[i+1:]
		} else {
			end := strings.IndexAny(s, " \t\n")
			if end < 0 {
				end = len(s)
			}
			val.WriteString(s[:end])
			s = s[end:]
		}
		out[key] = val.String()
	}
	return out, nil
}
