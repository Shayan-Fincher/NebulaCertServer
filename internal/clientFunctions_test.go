package internal

import (
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestWriteCertFilesReturnsErrorForNonCreatedResponse(t *testing.T) {
	cmd := CmdClientinput{CertLocation: t.TempDir()}
	resp := &http.Response{
		StatusCode: http.StatusInternalServerError,
		Body:       io.NopCloser(strings.NewReader("server error")),
	}

	err := cmd.WriteCertFiles(resp)
	if err == nil {
		t.Fatal("WriteCertFiles() error = nil, want status error")
	}
	if !strings.Contains(err.Error(), "unexpected status code: 500") {
		t.Fatalf("WriteCertFiles() error = %q, want status code", err.Error())
	}
}
