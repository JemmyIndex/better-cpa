package plugin

import (
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base32"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode"
)

const (
	totpPeriod = 30
	totpDigits = 6
)

// normalizeTOTPSecret matches the input accepted by 2fa.fun/otplib:
// case-insensitive Base32, optional spaces or hyphens, and optional padding.
func normalizeTOTPSecret(raw string) (string, error) {
	var b strings.Builder
	for _, r := range raw {
		switch {
		case unicode.IsSpace(r), r == '-':
			continue
		case r >= 'a' && r <= 'z':
			b.WriteRune(r - 'a' + 'A')
		case r >= 'A' && r <= 'Z', r >= '2' && r <= '7', r == '=':
			b.WriteRune(r)
		default:
			return "", errors.New("2FA 密钥格式无效")
		}
	}
	value := strings.TrimRight(b.String(), "=")
	if len(value) < 8 || len(value) > 128 {
		return "", errors.New("2FA 密钥长度无效")
	}
	if len(value)%8 == 1 || len(value)%8 == 3 || len(value)%8 == 6 {
		return "", errors.New("2FA 密钥格式无效")
	}
	return value, nil
}

func decodeTOTPSecret(secret string) ([]byte, error) {
	secret, err := normalizeTOTPSecret(secret)
	if err != nil {
		return nil, err
	}
	padding := (8 - len(secret)%8) % 8
	decoded, err := base32.StdEncoding.DecodeString(secret + strings.Repeat("=", padding))
	if err != nil || len(decoded) == 0 {
		return nil, errors.New("2FA 密钥格式无效")
	}
	return decoded, nil
}

func totpCode(secret string, at time.Time) (string, error) {
	key, err := decodeTOTPSecret(secret)
	if err != nil {
		return "", err
	}
	counter := uint64(at.Unix() / totpPeriod)
	if at.Unix() < 0 {
		return "", errors.New("时间无效")
	}
	return totpCodeAtCounter(key, counter), nil
}

func totpCodeAtCounter(key []byte, counter uint64) string {
	var message [8]byte
	binary.BigEndian.PutUint64(message[:], counter)
	mac := hmac.New(sha1.New, key)
	mac.Write(message[:])
	sum := mac.Sum(nil)
	offset := sum[len(sum)-1] & 0x0f
	value := binary.BigEndian.Uint32(sum[offset:offset+4]) & 0x7fffffff
	return fmt.Sprintf("%0*d", totpDigits, value%1_000_000)
}

func waitForFreshTOTPWindow(ctxDone <-chan struct{}, now func() time.Time) (time.Time, error) {
	current := now()
	remaining := time.Duration(totpPeriod)*time.Second - time.Duration(current.Unix()%totpPeriod)*time.Second
	if remaining > 2*time.Second {
		return current, nil
	}
	timer := time.NewTimer(remaining + 250*time.Millisecond)
	defer timer.Stop()
	select {
	case <-ctxDone:
		return time.Time{}, errors.New("自动化已停止")
	case <-timer.C:
		return now(), nil
	}
}
