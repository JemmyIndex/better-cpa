package plugin

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"strings"
)

const (
	credentialBlobVersion = 1
	credentialKeySalt     = "better-cpa/account-credentials/salt/v1"
	credentialKeyInfo     = "better-cpa/account-credentials/aes-256-gcm/v1"
)

// accountCredential is the plaintext kept only in memory for an automation run.
// It must never be serialized into state, responses, logs, or test fixtures.
type accountCredential struct {
	Email        string `json:"email"`
	Password     string `json:"password,omitempty"`
	TwoFA        string `json:"twofa,omitempty"`
	RefreshToken string `json:"refresh_token,omitempty"`
	AccessToken  string `json:"access_token,omitempty"`
	IDToken      string `json:"id_token,omitempty"`
	AccountID    string `json:"account_id,omitempty"`
	LastRefresh  string `json:"last_refresh,omitempty"`
	Expired      string `json:"expired,omitempty"`
	PlanType     string `json:"plan_type,omitempty"`
}

func (c accountCredential) canPasswordLogin() bool {
	return c.Password != "" && c.TwoFA != ""
}

func (c accountCredential) canRefreshOAuth() bool {
	return c.RefreshToken != ""
}

func (c accountCredential) hasOAuthMaterial() bool {
	return c.RefreshToken != "" || c.AccessToken != "" || c.IDToken != ""
}

type encryptedCredential struct {
	Version    int    `json:"v"`
	Nonce      string `json:"n"`
	Ciphertext string `json:"c"`
}

func credentialKey() ([]byte, error) {
	var raw string
	if path := strings.TrimSpace(os.Getenv("BETTER_CPA_CREDENTIAL_KEY_FILE")); path != "" {
		b, err := os.ReadFile(path)
		if err != nil {
			return nil, errors.New("无法读取凭据加密密钥文件")
		}
		raw = strings.TrimSpace(string(b))
		if raw == "" {
			return nil, errors.New("凭据加密密钥文件为空")
		}
	} else if value := strings.TrimSpace(os.Getenv("BETTER_CPA_CREDENTIAL_KEY")); value != "" {
		raw = value
	} else {
		raw = key()
		if raw == "" {
			return nil, errors.New("未配置凭据加密密钥；请配置 CPA 管理密钥或 BETTER_CPA_CREDENTIAL_KEY")
		}
	}
	if decoded, ok := decodeCredentialKey(raw); ok {
		raw = string(decoded)
	}
	return hkdfSHA256([]byte(raw), []byte(credentialKeySalt), []byte(credentialKeyInfo), 32), nil
}

func decodeCredentialKey(raw string) ([]byte, bool) {
	value := strings.TrimSpace(raw)
	if value == "" {
		return nil, false
	}
	if after, ok := strings.CutPrefix(value, "base64:"); ok {
		value = strings.TrimSpace(after)
	}
	for _, encoding := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if decoded, err := encoding.DecodeString(value); err == nil && len(decoded) == 32 {
			return decoded, true
		}
	}
	if len(value) == 64 {
		if decoded, err := hex.DecodeString(value); err == nil && len(decoded) == 32 {
			return decoded, true
		}
	}
	return nil, false
}

func hkdfSHA256(ikm, salt, info []byte, length int) []byte {
	extract := hmac.New(sha256.New, salt)
	extract.Write(ikm)
	prk := extract.Sum(nil)
	out := make([]byte, 0, length)
	var previous []byte
	for counter := byte(1); len(out) < length; counter++ {
		expand := hmac.New(sha256.New, prk)
		expand.Write(previous)
		expand.Write(info)
		expand.Write([]byte{counter})
		previous = expand.Sum(nil)
		out = append(out, previous...)
	}
	return out[:length]
}

func credentialAAD(authID, email string) []byte {
	return []byte("better-cpa:account-credential:v1\x00" + authID + "\x00" + emailKey(email))
}

func sealCredential(authID, email string, credential accountCredential) (encryptedCredential, error) {
	email = emailKey(email)
	credential.Email = email
	if authID == "" || !validEmail(email) {
		return encryptedCredential{}, errors.New("关联账号标识无效")
	}
	if credential.Password != "" {
		if len(credential.Password) > 4096 {
			return encryptedCredential{}, errors.New("密码过长")
		}
		secret, err := normalizeTOTPSecret(credential.TwoFA)
		if err != nil {
			return encryptedCredential{}, err
		}
		if _, err := decodeTOTPSecret(secret); err != nil {
			return encryptedCredential{}, err
		}
		credential.TwoFA = secret
	} else if credential.TwoFA != "" {
		return encryptedCredential{}, errors.New("已保存的 2FA 密钥缺少对应密码")
	}
	if !credential.canPasswordLogin() && !credential.hasOAuthMaterial() {
		return encryptedCredential{}, errors.New("密码或 OAuth 凭证为空")
	}
	if err := normalizeOAuthCredential(&credential); err != nil {
		return encryptedCredential{}, err
	}
	key, err := credentialKey()
	if err != nil {
		return encryptedCredential{}, err
	}
	plain, err := json.Marshal(credential)
	if err != nil {
		return encryptedCredential{}, errors.New("无法编码账号凭据")
	}
	defer clear(plain)
	block, err := aes.NewCipher(key)
	if err != nil {
		return encryptedCredential{}, errors.New("无法初始化凭据加密")
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return encryptedCredential{}, errors.New("无法初始化凭据加密")
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return encryptedCredential{}, errors.New("无法生成凭据随机数")
	}
	ciphertext := gcm.Seal(nil, nonce, plain, credentialAAD(authID, email))
	return encryptedCredential{
		Version:    credentialBlobVersion,
		Nonce:      base64.RawStdEncoding.EncodeToString(nonce),
		Ciphertext: base64.RawStdEncoding.EncodeToString(ciphertext),
	}, nil
}

func openCredential(authID, email string, blob encryptedCredential) (accountCredential, error) {
	email = emailKey(email)
	if blob.Version != credentialBlobVersion || blob.Nonce == "" || blob.Ciphertext == "" {
		return accountCredential{}, errors.New("已保存的账号凭据格式无效")
	}
	if len(blob.Ciphertext) > 128<<10 {
		return accountCredential{}, errors.New("已保存的账号凭据过大")
	}
	nonce, err := base64.RawStdEncoding.DecodeString(blob.Nonce)
	if err != nil || len(nonce) != 12 {
		return accountCredential{}, errors.New("已保存的账号凭据格式无效")
	}
	ciphertext, err := base64.RawStdEncoding.DecodeString(blob.Ciphertext)
	if err != nil || len(ciphertext) < 16 {
		return accountCredential{}, errors.New("已保存的账号凭据格式无效")
	}
	key, err := credentialKey()
	if err != nil {
		return accountCredential{}, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return accountCredential{}, errors.New("无法初始化凭据解密")
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return accountCredential{}, errors.New("无法初始化凭据解密")
	}
	plain, err := gcm.Open(nil, nonce, ciphertext, credentialAAD(authID, email))
	if err != nil {
		return accountCredential{}, errors.New("无法解密账号凭据；请检查加密密钥是否已更换")
	}
	defer clear(plain)
	var credential accountCredential
	if json.Unmarshal(plain, &credential) != nil || emailKey(credential.Email) != email {
		return accountCredential{}, errors.New("已保存的账号凭据校验失败")
	}
	if credential.Password != "" {
		secret, err := normalizeTOTPSecret(credential.TwoFA)
		if err != nil {
			return accountCredential{}, errors.New("已保存的 2FA 密钥无效")
		}
		credential.TwoFA = secret
	} else if credential.TwoFA != "" {
		return accountCredential{}, errors.New("已保存的账号凭据校验失败")
	}
	if !credential.canPasswordLogin() && !credential.hasOAuthMaterial() {
		return accountCredential{}, errors.New("已保存的账号凭据校验失败")
	}
	if err := normalizeOAuthCredential(&credential); err != nil {
		return accountCredential{}, errors.New("已保存的 OAuth 凭据无效")
	}
	credential.Email = email
	return credential, nil
}

func normalizeOAuthCredential(credential *accountCredential) error {
	for _, value := range []*string{
		&credential.RefreshToken, &credential.AccessToken, &credential.IDToken,
		&credential.AccountID, &credential.LastRefresh, &credential.Expired, &credential.PlanType,
	} {
		*value = strings.TrimSpace(*value)
		if len(*value) > 32<<10 {
			return errors.New("OAuth 凭据字段过长")
		}
		for _, r := range *value {
			if r < 0x20 || r == 0x7f {
				return errors.New("OAuth 凭据字段包含无效字符")
			}
		}
	}
	return nil
}

func validEmail(value string) bool {
	value = strings.TrimSpace(value)
	if value == "" || len(value) > 254 || strings.Count(value, "@") != 1 {
		return false
	}
	local, domain, _ := strings.Cut(value, "@")
	if local == "" || domain == "" || strings.HasPrefix(domain, ".") || strings.HasSuffix(domain, ".") || !strings.Contains(domain, ".") {
		return false
	}
	for _, r := range value {
		if r <= 0x20 || r == 0x7f || strings.ContainsRune("<>[]", r) {
			return false
		}
	}
	return true
}
