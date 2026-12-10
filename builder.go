package atlas_claims

import (
	"fmt"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

const (
	STKAudience = "ib-stk"

	DefaultIssuer          = "atlas-claims"
	DefaultAudience        = STKAudience
	DefaultService         = "all"
	DefaultSubjectType     = "s2s"
	DefaultSubjectAuthType = "bearer"
)

func BuildJwt(claims *Claims, hmacKey string, expires_duration time.Duration) (string, error) {
	if len(strings.TrimSpace(hmacKey)) < 1 {
		return "", fmt.Errorf("non-empty hmac key is required")
	}

	// standard claims
	if claims.Issuer == "" {
		claims.Issuer = DefaultIssuer
	}
	if len(claims.Audience) == 0 {
		claims.Audience = jwt.ClaimStrings{DefaultAudience}
	}
	if claims.IssuedAt == nil {
		claims.IssuedAt = jwt.NewNumericDate(time.Now())
	}
	if claims.NotBefore == nil {
		claims.NotBefore = claims.IssuedAt
	}
	if claims.ExpiresAt == nil {
		claims.ExpiresAt = jwt.NewNumericDate(claims.IssuedAt.Add(expires_duration))
	}

	// non-standard claims
	if claims.AccountId == "" && !(len(claims.Audience) == 1 && claims.Audience[0] == STKAudience) {
		claims.AccountId = "0"
	}
	if claims.Service == "" {
		claims.Service = DefaultService
	}
	if claims.Subject.Id == "" {
		claims.Subject.Id = fmt.Sprintf("service.%s.%d", claims.Service, claims.IssuedAt.Unix())
	}
	if claims.Subject.SubjectType == "" {
		claims.Subject.SubjectType = DefaultSubjectType
	}
	if claims.Subject.AuthenticationType == "" {
		claims.Subject.AuthenticationType = DefaultSubjectAuthType
	}

	// sign the jwt
	token := jwt.NewWithClaims(jwt.SigningMethodHS512, claims)
	tokenString, err := token.SignedString([]byte(hmacKey))
	if err != nil {
		return "", fmt.Errorf("failed to sign claim: %v", err)
	}

	return tokenString, nil
}
