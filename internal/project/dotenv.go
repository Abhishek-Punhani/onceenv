package project

import (
	"fmt"
	"strings"

	"github.com/Abhishek-Punhani/onceenv/internal/team"
)

// Pair is one line of a .env file.
type Pair struct{ Key, Value string }

// ParseDotenv reads KEY=value lines the way common dotenv libraries do. It never
// expands $VAR: an importer must keep a password such as pa$$word as it is.
// Errors name the line and never quote it.
func ParseDotenv(text string) ([]Pair, error) {
	text = strings.ReplaceAll(strings.TrimPrefix(text, "\ufeff"), "\r\n", "\n")
	var out []Pair
	line := 1
	for len(text) > 0 {
		cur, rest, _ := strings.Cut(text, "\n")
		t := strings.TrimSpace(cur)
		if t == "" || strings.HasPrefix(t, "#") {
			text, line = rest, line+1
			continue
		}
		eq := strings.IndexByte(cur, '=')
		if eq < 0 {
			return nil, fmt.Errorf("line %d: expected KEY=value", line)
		}
		key := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(cur[:eq]), "export "))
		if !team.ValidKey(key) {
			return nil, fmt.Errorf("line %d: bad variable name", line)
		}
		v := strings.TrimLeft(cur[eq+1:], " \t")
		if v == "" || !strings.ContainsRune("\"'`", rune(v[0])) {
			if strings.HasPrefix(v, "#") {
				v = ""
			}
			for _, c := range []string{" #", "\t#"} {
				if i := strings.Index(v, c); i >= 0 {
					v = v[:i]
				}
			}
			out = append(out, Pair{key, strings.TrimSpace(v)})
			text, line = rest, line+1
			continue
		}
		// Quoted, possibly over several lines.
		q := v[0]
		body := v[1:]
		if rest != "" || strings.Contains(text, "\n") {
			body += "\n" + rest
		}
		var sb strings.Builder
		end := -1
		for i := 0; i < len(body); i++ {
			if body[i] == q {
				end = i
				break
			}
			if q == '"' && body[i] == '\\' && i+1 < len(body) {
				i++
				switch body[i] {
				case 'n':
					sb.WriteByte('\n')
				case 'r':
					sb.WriteByte('\r')
				case 't':
					sb.WriteByte('\t')
				case '"', '\\', '$':
					sb.WriteByte(body[i])
				default:
					sb.WriteByte('\\')
					sb.WriteByte(body[i])
				}
				continue
			}
			sb.WriteByte(body[i])
		}
		if end < 0 {
			return nil, fmt.Errorf("line %d: missing closing quote", line)
		}
		out = append(out, Pair{key, sb.String()})
		tail, after, _ := strings.Cut(body[end+1:], "\n")
		if x := strings.TrimSpace(tail); x != "" && !strings.HasPrefix(x, "#") {
			return nil, fmt.Errorf("line %d: unexpected text after the closing quote", line)
		}
		line += strings.Count(body[:end], "\n") + 1
		text = after
	}
	return out, nil
}
