package atlas_claims

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc/metadata"
)

func TestGetAccountID(t *testing.T) {
	var accountIDTests = []struct {
		claims   *Claims
		expected string
		err      error
	}{
		{
			claims: &Claims{
				AccountId: "id-abc-123",
			},
			expected: "id-abc-123",
			err:      nil,
		},
		{
			claims: &Claims{
				AccountId:     "id-abc-123",
				CompartmentID: "cmp-1",
			},
			expected: "id-abc-123",
			err:      nil,
		},
		{
			claims:   &Claims{},
			expected: "",
			err:      errMissingField,
		},
	}
	for _, test := range accountIDTests {
		token := makeToken(test.claims, t)
		ctx := contextWithToken(token, DefaultSubjectAuthType)
		actual, err := GetAccountID(ctx)
		if err != test.err {
			t.Errorf("Invalid error value: %v - expected %v", err, test.err)
		}
		if actual != test.expected {
			t.Errorf("Invalid AccountID: %v - expected %v", actual, test.expected)
		}
	}
}

func TestGetCompartmentID(t *testing.T) {
	var compartmentIDTests = []struct {
		claims   *Claims
		expected string
	}{
		{
			claims: &Claims{
				AccountId:     "id-abc-123",
				CompartmentID: "",
			},
			expected: "",
		},
		{
			claims: &Claims{
				AccountId:     "id-abc-123",
				CompartmentID: "cmp-1",
			},
			expected: "cmp-1",
		},
		{
			claims:   &Claims{},
			expected: "",
		},
	}
	for _, test := range compartmentIDTests {
		token := makeToken(test.claims, t)
		ctx := contextWithToken(token, DefaultSubjectAuthType)
		actual, _ := GetCompartmentID(ctx)
		if actual != test.expected {
			t.Errorf("Invalid CompartmentID: %v - expected %v", actual, test.expected)
		}
	}
}

func TestGetAccountAndCompartmentID(t *testing.T) {
	var accountIDTests = []struct {
		claims              *Claims
		expectedAccount     string
		expectedCompartment string
		err                 error
	}{
		{
			claims: &Claims{
				AccountId: "id-abc-123",
			},
			expectedAccount:     "id-abc-123",
			expectedCompartment: "",
			err:                 nil,
		},
		{
			claims: &Claims{
				AccountId:     "id-abc-123",
				CompartmentID: "",
			},
			expectedAccount:     "id-abc-123",
			expectedCompartment: "",
			err:                 nil,
		},
		{
			claims: &Claims{
				AccountId:     "id-abc-123",
				CompartmentID: "cmp-1",
			},
			expectedAccount:     "id-abc-123",
			expectedCompartment: "cmp-1",
			err:                 nil,
		},
		{
			claims:              &Claims{},
			expectedAccount:     "",
			expectedCompartment: "",
			err:                 errMissingField,
		},
	}
	for _, test := range accountIDTests {
		token := makeToken(test.claims, t)
		ctx := contextWithToken(token, DefaultSubjectAuthType)
		account, compartment, err := GetAccountAndCompartmentID(ctx)
		if err != test.err {
			t.Errorf("Invalid error value: %v - expected %v", err, test.err)
		}
		if account != test.expectedAccount {
			t.Errorf("Invalid AccountID: %v - expected %v", account, test.expectedAccount)
		}
		if compartment != test.expectedCompartment {
			t.Errorf("Invalid CompartmentID: %v - expected %v", compartment, test.expectedCompartment)
		}
	}
}

// contextWithToken creates a context with a JWT
func contextWithToken(token, tokenType string) context.Context {
	md := metadata.Pairs(
		"authorization", fmt.Sprintf("%s %s", tokenType, token),
	)
	return metadata.NewIncomingContext(context.Background(), md)
}

// makeToken creates a JWT
func makeToken(claims *Claims, t *testing.T) string {
	cfgStandardClaimsExpires := time.Hour * 24 * 365
	testToken, err := BuildJwt(claims, "hmackey", cfgStandardClaimsExpires)
	if err != nil {
		t.Fatalf("Error when building token: %v", err)
	}

	return testToken
}

// v1 consumers (jwt/v4 StandardClaims) parse aud as a string; an array breaks them.
func TestBuildJwtAudienceIsScalar(t *testing.T) {
	token := makeToken(&Claims{AccountId: "1"}, t)
	payload, err := base64.RawURLEncoding.DecodeString(strings.Split(token, ".")[1])
	if err != nil {
		t.Fatal(err)
	}
	var body map[string]interface{}
	if err := json.Unmarshal(payload, &body); err != nil {
		t.Fatal(err)
	}
	if body["aud"] != DefaultAudience {
		t.Errorf("aud = %#v, want %q", body["aud"], DefaultAudience)
	}
	claims, errs := ParseUnverifiedClaimsFromJwtStrings([]string{token})
	if len(errs) > 0 || claims.Audience[0] != DefaultAudience {
		t.Errorf("round trip failed: %v %v", errs, claims)
	}
}
