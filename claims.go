package atlas_claims

import (
	"fmt"

	"github.com/golang-jwt/jwt/v5"
)

func init() {
	// Emit "aud":"x" rather than "aud":["x"] for single-element audiences so
	// consumers still on atlas-claims v1 (jwt/v4 StandardClaims, Audience string)
	// can parse tokens minted by this module.
	// WARNING: process-global in golang-jwt/jwt/v5.
	jwt.MarshalSingleStringAsArray = false
}

// Subject describes the authenticated entity making a request.
type Subject struct {
	Id                 string `json:"id,omitempty"`                // user_email if authentication_type=(user_jwt|api_key)
	SubjectType        string `json:"subject_type"`                //valid values: user/s2s
	AuthenticationId   string `json:"authentication_id,omitempty"` // the id of the api_key if authentication_type=token
	AuthenticationType string `json:"authentication_type"`         //valid values: bearer/token
}

// Claims models the claims that atlas authz cares about.
type Claims struct {
	UserId            string   `json:"user_id,omitempty"`
	IdentityUserId    string   `json:"identity_user_id,omitempty"`
	AccountId         string   `json:"account_id,omitempty"`
	IdentityAccountId string   `json:"identity_account_id,omitempty"`
	Service           string   `json:"service,omitempty"`
	Groups            []string `json:"groups,omitempty"`
	Subject           Subject  `json:"subject"`
	CompartmentID     string   `json:"compartment_id,omitempty"`
	jwt.RegisteredClaims
}

// Validate implements jwt.ClaimsValidator, called by the jwt/v5 Validator
// during verified parses. Multi-audience tokens are rejected because v1
// consumers parse aud as a plain string and cannot handle arrays.
func (c Claims) Validate() error {
	if len(c.Audience) > 1 {
		return fmt.Errorf("aud: expected at most one audience, got %d", len(c.Audience))
	}
	return nil
}
