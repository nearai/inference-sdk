package nearai

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"strings"
)

// External clients own their question and answer schemas. Only multipart
// requests need rewriting. Plain JSON must reach the signer byte for byte.
func parseSystemOneRequest(headers http.Header, body []byte) (string, []byte, error) {
	if err := validateHeaders(headers); err != nil {
		return "", nil, err
	}
	media, params, err := mime.ParseMediaType(headers.Get("Content-Type"))
	encoding := strings.TrimSpace(headers.Get("Content-Encoding"))
	if err != nil || (encoding != "" && !strings.EqualFold(encoding, "identity")) {
		return "", nil, invalidDecisionInput("an uncompressed System One request")
	}
	switch media {
	case "application/json":
		input, err := decodeSystemOneInput(bytes.TrimPrefix(body, []byte("\xef\xbb\xbf")))
		if err != nil {
			return "", nil, err
		}
		return input.model, body, nil
	case "multipart/form-data":
		return inlineSystemOneImages(body, params["boundary"])
	default:
		return "", nil, invalidDecisionInput("an uncompressed System One request")
	}
}

func inlineSystemOneImages(body []byte, boundary string) (string, []byte, error) {
	invalid := invalidDecisionInput("a TypeSafe System One request with PNG or JPEG images")
	// The entire form is already buffered. Keep the image data off disk.
	form, err := multipart.NewReader(bytes.NewReader(body), boundary).ReadForm(int64(len(body)))
	if err != nil {
		return "", nil, invalid
	}
	defer form.RemoveAll()
	if len(form.Value["request"]) != 1 || len(form.File["request"]) != 0 {
		return "", nil, invalid
	}
	raw := []byte(form.Value["request"][0])
	if !json.Valid(raw) {
		return "", nil, invalid
	}
	input, err := decodeSystemOneInput(raw)
	if err != nil {
		return "", nil, err
	}
	assets, ok := input.fields["assets"].(map[string]any)
	if !ok {
		return "", nil, invalid
	}
	for name, item := range assets {
		asset, _ := item.(map[string]any)
		part, _ := asset["part"].(string)
		files := form.File[part]
		if part == "" || len(files) != 1 || len(form.Value[part]) != 0 {
			return "", nil, invalid
		}
		format := mediaTypeEssence(files[0].Header.Get("Content-Type"))
		if format != "image/png" && format != "image/jpeg" {
			return "", nil, invalid
		}
		file, err := files[0].Open()
		if err != nil {
			return "", nil, invalid
		}
		data, err := io.ReadAll(file)
		file.Close()
		if err != nil {
			return "", nil, invalid
		}
		assets[name] = SystemOneImageAsset{
			Type: "image", Format: strings.TrimPrefix(format, "image/"),
			DataBase64: base64.StdEncoding.EncodeToString(data),
		}
	}
	wire, err := json.Marshal(input.fields)
	if err != nil {
		return "", nil, invalid
	}
	return input.model, wire, nil
}
