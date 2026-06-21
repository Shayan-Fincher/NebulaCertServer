package internal

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func initTestDB(t *testing.T) {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "nebula.db")
	if err := Init_database(dbPath); err != nil {
		t.Fatalf("Init_database() error = %v", err)
	}
}

func TestTimeConvertRejectsInvalidInput(t *testing.T) {
	tests := []string{"", "x", "10x"}

	for _, tt := range tests {
		t.Run(tt, func(t *testing.T) {
			if _, err := TimeConvert(tt); err == nil {
				t.Fatalf("TimeConvert(%q) error = nil", tt)
			}
		})
	}
}

func TestTimeConvertAcceptsSupportedUnits(t *testing.T) {
	tests := []string{"1d", "1m", "1y", "1h", "1M"}

	for _, tt := range tests {
		t.Run(tt, func(t *testing.T) {
			got, err := TimeConvert(tt)
			if err != nil {
				t.Fatalf("TimeConvert(%q) error = %v", tt, err)
			}
			if got <= 0 {
				t.Fatalf("TimeConvert(%q) = %v, want positive duration", tt, got)
			}
		})
	}
}

func TestCheckAndAddIPRejectsRequestedIPOutsideRange(t *testing.T) {
	initTestDB(t)

	preferredIP := netip.MustParseAddr("10.0.1.5")
	_, err := CheckAndAddIP(
		&DB_Nebula_info{IP_Range: "10.0.0.0/24"},
		&Cert_parameters{PreferredIP: preferredIP},
	)
	if err == nil {
		t.Fatal("CheckAndAddIP() error = nil, want out-of-range error")
	}
}

func TestCheckAndAddIPRejectsDuplicateRequestedIP(t *testing.T) {
	initTestDB(t)

	host := DB_Hosts{IDHash: "host-1", NebulaIP: "10.0.0.10"}
	if err := DBConnection.Create(&host).Error; err != nil {
		t.Fatalf("Create host error = %v", err)
	}

	preferredIP := netip.MustParseAddr("10.0.0.10")
	_, err := CheckAndAddIP(
		&DB_Nebula_info{IP_Range: "10.0.0.0/24"},
		&Cert_parameters{PreferredIP: preferredIP},
	)
	if err == nil {
		t.Fatal("CheckAndAddIP() error = nil, want duplicate IP error")
	}
}

func TestCheckAndAddIPReturnsFirstAvailableIP(t *testing.T) {
	initTestDB(t)

	got, err := CheckAndAddIP(
		&DB_Nebula_info{IP_Range: "10.0.0.0/24"},
		&Cert_parameters{},
	)
	if err != nil {
		t.Fatalf("CheckAndAddIP() error = %v", err)
	}
	if got.Addr().String() != "10.0.0.1" {
		t.Fatalf("CheckAndAddIP() addr = %s, want 10.0.0.1", got.Addr())
	}
}

func TestHTTPRenewRequiresValidToken(t *testing.T) {
	initTestDB(t)

	handler := HTTPrenewFunc(&DB_Nebula_info{
		CADuration:          time.Hour.String(),
		CA_GracefulDuration: time.Minute.String(),
		HostDuration:        "1h",
		IP_Range:            "10.0.0.0/24",
		CAname:              "test-ca",
	})

	req := httptest.NewRequest(http.MethodPost, "/renew", strings.NewReader(`{"api_key":"missing","hostcert":"YWJj","idhash":"host-1"}`))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("renew status = %d, want %d", rec.Code, http.StatusBadRequest)
	}
	if !strings.Contains(rec.Body.String(), "Token not found") {
		t.Fatalf("renew body = %q, want token error", rec.Body.String())
	}
}
