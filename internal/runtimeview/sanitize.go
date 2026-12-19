package runtimeview

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
)

// forbiddenKeyFragments lists case-insensitive JSON key substrings that MUST
// NEVER appear in telemetry events, UI API responses, or test reports.
var forbiddenKeyFragments = []string{
	"priv",
	"private_key",
	"secret",
	"r_inv",
	"rinv",
	"blinded_msg",
	"blind_sig",
	"raw_signed",
	"raw_tx",
	"salt",
	"admin_token",
	"user_token",
	"auth_token",
	"bearer",
	"password",
	"mnemonic",
	"seed_hex",
	"ecdsa_key",
	"priv_der",
}

var (
	reBearerVal = regexp.MustCompile(`(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{8,}`)
	reAuthKV    = regexp.MustCompile(`(?i)(admin[_-]?token|user[_-]?token|telemetry[_-]?token|private[_-]?key|vva[_-]?key|buyer[_-]?key)\s*[:=]\s*[^\s,"']+`)
)

// IsForbiddenKey reports whether a JSON field name denotes secret material.
func IsForbiddenKey(key string) bool {
	lk := strings.ToLower(strings.TrimSpace(key))
	if lk == "" {
		return false
	}
	for _, frag := range forbiddenKeyFragments {
		if strings.Contains(lk, frag) {
			return true
		}
	}
	return false
}

// SanitizeString redacts accidental Bearer tokens or secret key=value assignments
// from diagnostic strings or log excerpts.
func SanitizeString(s string) string {
	if s == "" {
		return s
	}
	s = reBearerVal.ReplaceAllString(s, "Bearer [REDACTED]")
	s = reAuthKV.ReplaceAllString(s, "$1=[REDACTED]")
	return s
}

// SanitizeMap returns a deep-copied map with all forbidden keys dropped and
// string values scrubbed of token/key patterns.
func SanitizeMap(in map[string]any) map[string]any {
	if in == nil {
		return nil
	}
	out := make(map[string]any, len(in))
	for k, v := range in {
		if IsForbiddenKey(k) {
			continue
		}
		out[k] = SanitizeValue(v)
	}
	return out
}

// SanitizeValue recursively removes forbidden map keys and scrubs strings.
func SanitizeValue(v any) any {
	switch tv := v.(type) {
	case string:
		return SanitizeString(tv)
	case map[string]any:
		return SanitizeMap(tv)
	case []any:
		out := make([]any, len(tv))
		for i, elem := range tv {
			out[i] = SanitizeValue(elem)
		}
		return out
	default:
		return v
	}
}

// StructToSanitizedMap marshals any DTO to JSON and returns a sanitized generic map
// safe for event payloads and audit inspection.
func StructToSanitizedMap(v any) (map[string]any, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, err
	}
	return SanitizeMap(m), nil
}

// AuditNoSecrets verifies that JSON-encoded v contains no forbidden secret keys
// and none of the supplied literal secret values (such as runtime tokens or keys).
func AuditNoSecrets(v any, forbiddenLiterals ...string) error {
	raw, err := json.Marshal(v)
	if err != nil {
		return fmt.Errorf("runtimeview: audit marshal: %w", err)
	}
	var parsed any
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return fmt.Errorf("runtimeview: audit unmarshal: %w", err)
	}
	if keyPath, ok := findForbiddenKey(parsed, ""); ok {
		return fmt.Errorf("runtimeview: forbidden secret field %q found in payload", keyPath)
	}
	rawStr := string(raw)
	for _, lit := range forbiddenLiterals {
		lit = strings.TrimSpace(lit)
		if len(lit) >= 8 && strings.Contains(rawStr, lit) {
			return fmt.Errorf("runtimeview: forbidden secret literal leaked in payload")
		}
	}
	return nil
}

func findForbiddenKey(v any, prefix string) (string, bool) {
	switch tv := v.(type) {
	case map[string]any:
		for k, child := range tv {
			path := k
			if prefix != "" {
				path = prefix + "." + k
			}
			if IsForbiddenKey(k) {
				return path, true
			}
			if bad, ok := findForbiddenKey(child, path); ok {
				return bad, true
			}
		}
	case []any:
		for i, child := range tv {
			path := fmt.Sprintf("%s[%d]", prefix, i)
			if bad, ok := findForbiddenKey(child, path); ok {
				return bad, true
			}
		}
	}
	return "", false
}
