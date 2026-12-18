package cxml

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"hash"
	"strings"
	"time"
)

// ErrInvalidCredentialMac indicates that a <CredentialMac> token failed validation or expired.
var ErrInvalidCredentialMac = errors.New("ERR_INVALID_CREDENTIAL_MAC")

var credentialMacTimeLayouts = []string{
	time.RFC3339Nano,
	time.RFC3339,
	"2006-01-02T15:04:05.999999999-0700",
	"2006-01-02T15:04:05-0700",
	"2006-01-02T15:04:05Z",
}

func parseCredentialMacTime(raw string) (time.Time, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return time.Time{}, errors.New("empty timestamp")
	}
	for _, layout := range credentialMacTimeLayouts {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC(), nil
		}
	}
	return time.Time{}, fmt.Errorf("invalid cXML datetime %q", raw)
}

func macAlgorithmSpec(algorithm string) (func() hash.Hash, int, error) {
	switch strings.ToUpper(strings.TrimSpace(algorithm)) {
	case "":
		return nil, 0, errors.New("CredentialMac algorithm is required")
	case "HMAC-SHA1-96":
		return sha1.New, 12, nil
	case "HMAC-MD5-96":
		return nil, 0, errors.New("HMAC-MD5-96 is disabled by default; use HMAC-SHA256-128 or HMAC-SHA256")
	case "HMAC-SHA256-128":
		return sha256.New, 16, nil
	case "HMAC-SHA256":
		return sha256.New, sha256.Size, nil
	default:
		return nil, 0, fmt.Errorf("unsupported CredentialMac algorithm %q", algorithm)
	}
}

// ComputeCredentialMac computes a base64-encoded cXML FromSenderCredentials MAC using raw UTF-8 secret bytes.
// Every canonical segment is terminated with a single 0x00 byte per the cXML 1.2 specification.
func ComputeCredentialMac(algorithm, secret, fromDomain, fromIdentity, senderDomain, senderIdentity, creationDate, expirationDate string) (string, error) {
	if secret == "" {
		return "", fmt.Errorf("%w: empty shared secret", ErrInvalidCredentialMac)
	}
	newHash, truncLen, err := macAlgorithmSpec(algorithm)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrInvalidCredentialMac, err)
	}
	fDom := strings.ToLower(strings.TrimSpace(fromDomain))
	fID := strings.ToLower(strings.TrimSpace(fromIdentity))
	sDom := strings.ToLower(strings.TrimSpace(senderDomain))
	sID := strings.ToLower(strings.TrimSpace(senderIdentity))
	if fDom == "" || fID == "" || sDom == "" || sID == "" {
		return "", fmt.Errorf("%w: empty from/sender credential domain or identity", ErrInvalidCredentialMac)
	}
	fields := []string{
		fDom,
		fID,
		sDom,
		sID,
		strings.TrimSpace(creationDate),
		strings.TrimSpace(expirationDate),
	}
	var msg bytes.Buffer
	for _, f := range fields {
		if strings.IndexByte(f, 0) >= 0 {
			return "", fmt.Errorf("%w: credential field contains null byte", ErrInvalidCredentialMac)
		}
		msg.WriteString(f)
		msg.WriteByte(0)
	}
	h := hmac.New(newHash, []byte(secret))
	_, _ = h.Write(msg.Bytes())
	sum := h.Sum(nil)
	if len(sum) < truncLen {
		return "", fmt.Errorf("%w: digest shorter than %d bytes", ErrInvalidCredentialMac, truncLen)
	}
	return base64.StdEncoding.EncodeToString(sum[:truncLen]), nil
}

// VerifyCredentialMac verifies a <CredentialMac type="FromSenderCredentials"> token against secret and now.
func VerifyCredentialMac(mac *CredentialMac, secret, fromDomain, fromIdentity, senderDomain, senderIdentity string, now time.Time) error {
	if mac == nil {
		return fmt.Errorf("%w: missing CredentialMac", ErrInvalidCredentialMac)
	}
	if !strings.EqualFold(strings.TrimSpace(mac.Type), "FromSenderCredentials") {
		return fmt.Errorf("%w: unsupported CredentialMac type %q", ErrInvalidCredentialMac, mac.Type)
	}
	if strings.TrimSpace(mac.Value) == "" {
		return fmt.Errorf("%w: empty CredentialMac value", ErrInvalidCredentialMac)
	}
	createdAt, err := parseCredentialMacTime(mac.CreationDate)
	if err != nil {
		return fmt.Errorf("%w: invalid creationDate: %v", ErrInvalidCredentialMac, err)
	}
	expiresAt, err := parseCredentialMacTime(mac.ExpirationDate)
	if err != nil {
		return fmt.Errorf("%w: invalid expirationDate: %v", ErrInvalidCredentialMac, err)
	}
	nowUTC := now.UTC()
	if createdAt.After(nowUTC.Add(5 * time.Minute)) {
		return fmt.Errorf("%w: creationDate is in the future", ErrInvalidCredentialMac)
	}
	if expiresAt.Before(createdAt) {
		return fmt.Errorf("%w: expirationDate precedes creationDate", ErrInvalidCredentialMac)
	}
	if !nowUTC.Before(expiresAt) {
		return fmt.Errorf("%w: CredentialMac expired", ErrInvalidCredentialMac)
	}
	expectedB64, err := ComputeCredentialMac(
		mac.Algorithm,
		secret,
		fromDomain,
		fromIdentity,
		senderDomain,
		senderIdentity,
		mac.CreationDate,
		mac.ExpirationDate,
	)
	if err != nil {
		return err
	}
	wantBytes, err := base64.StdEncoding.DecodeString(expectedB64)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidCredentialMac, err)
	}
	gotBytes, err := base64.StdEncoding.DecodeString(strings.TrimSpace(mac.Value))
	if err != nil {
		return fmt.Errorf("%w: invalid base64 value", ErrInvalidCredentialMac)
	}
	if !hmac.Equal(gotBytes, wantBytes) {
		return fmt.Errorf("%w: MAC mismatch", ErrInvalidCredentialMac)
	}
	return nil
}
