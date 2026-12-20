package plugin

import (
	"better-cpa/internal/credentials"
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
)

const maxBodyBytes = 4 << 20

type hostCall func(string, any) (json.RawMessage, error)
type splitRequest struct {
	Text   string `json:"text"`
	Import bool   `json:"import"`
}
type splitResult struct {
	Count                int                   `json:"count"`
	Records              []credentials.Summary `json:"records"`
	Skipped              []int                 `json:"skipped,omitempty"`
	Imported             []string              `json:"imported"`
	CredentialsSaved     int                   `json:"credentials_saved,omitempty"`
	CredentialSaveFailed int                   `json:"credential_save_failed,omitempty"`
	FailedIndex          int                   `json:"failed_index,omitempty"`
	Error                string                `json:"error,omitempty"`
}

type hostAuthSaveRequest struct {
	Name string          `json:"name"`
	JSON json.RawMessage `json:"json"`
}

func split(body []byte, host hostCall) managementResponse {
	if len(body) > maxBodyBytes {
		return jsonResponse(http.StatusRequestEntityTooLarge, map[string]string{"error": "请求超过 4 MiB / Request exceeds 4 MiB"})
	}
	var input splitRequest
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if dec.Decode(&input) != nil || dec.Decode(new(any)) != io.EOF {
		return jsonResponse(http.StatusBadRequest, map[string]string{"error": "无效请求 / Invalid JSON request"})
	}
	records, err := credentials.ExtractJSON(input.Text)
	if err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, credentials.ErrTooLarge) || errors.Is(err, credentials.ErrTooMany) {
			status = http.StatusRequestEntityTooLarge
		}
		return jsonResponse(status, map[string]string{"error": err.Error()})
	}
	result := splitResult{Imported: []string{}}
	var valid []credentials.Record
	for _, r := range records {
		if r.Provider() == "" {
			result.Skipped = append(result.Skipped, r.Index)
			continue
		}
		valid = append(valid, r)
		result.Records = append(result.Records, r.Summary())
	}
	result.Count = len(valid)
	if result.Count == 0 {
		result.Error = "未找到包含有效 type 的对象 / No objects with a valid type"
		return jsonResponse(http.StatusBadRequest, result)
	}
	if input.Import {
		for _, r := range valid {
			name := r.Filename()
			raw, err := json.Marshal(r.Data)
			if err != nil {
				result.Error = "无法编码记录 / Could not encode record"
				result.FailedIndex = r.Index
				return jsonResponse(http.StatusInternalServerError, result)
			}
			reply, err := host("host.auth.save", hostAuthSaveRequest{Name: name, JSON: raw})
			if err != nil {
				result.Error = "host.auth.save: " + saveErrorSummary(err)
				result.FailedIndex = r.Index
				return jsonResponse(http.StatusBadGateway, result)
			}
			var saved struct{ Name string }
			if json.Unmarshal(reply, &saved) == nil && saved.Name != "" {
				name = saved.Name
			}
			result.Imported = append(result.Imported, name)
			// CPA has accepted the file. Keep an encrypted plugin-side copy for
			// token-backed re-login; failures here never trigger a duplicate import.
			if credential, ok := importedCredential(r); ok {
				if rememberImportedCredential(name, credential.Email, credential) {
					result.CredentialsSaved++
				} else {
					result.CredentialSaveFailed++
				}
			}
		}
	}
	return jsonResponse(http.StatusOK, result)
}

// Host messages can include disk paths, credential values or request fragments.
// Forward only known diagnostic phrases, never arbitrary host text.
func saveErrorSummary(err error) string {
	msg := strings.ToLower(err.Error())
	for _, phrase := range []string{
		"permission denied", "access is denied", "no space left on device", "not enough space", "disk full",
		"read-only file system", "no such file or directory", "invalid auth weight", "invalid auth file name",
		"invalid auth json", "invalid auth file", "auth directory is unavailable", "core auth manager unavailable",
		"unsupported host callback", "unknown_method", "unknown method", "host callback returned no response",
		"failed to write auth file", "deadline exceeded", "timeout",
	} {
		if strings.Contains(msg, phrase) {
			return phrase
		}
	}
	return "保存失败，请检查 CPA 日志 / Save failed, check CPA logs"
}
