package atlas_claims

import (
	"context"
	"errors"
	"strings"

	"github.com/golang-jwt/jwt/v5"
	"github.com/grpc-ecosystem/go-grpc-middleware/auth"
	"github.com/grpc-ecosystem/go-grpc-middleware/util/metautils"
)

const (
	SetJwtHeader = "set-authorization"
	JwtName      = "bearer"
)

var (
	errMissingField = errors.New("unable to get field from token")
)

func UnverifiedClaimsFromContext(ctx context.Context) (*Claims, bool) {
	bearer, newBearer := AuthBearersFromCtx(ctx)
	validClaim, _ := UnverifiedClaimFromBearers([]string{bearer}, []string{newBearer})
	return validClaim, validClaim != nil
}

func AuthBearersFromCtx(ctx context.Context) (string, string) {
	var newBearer string
	bearer, _ := grpc_auth.AuthFromMD(ctx, JwtName)
	val := metautils.ExtractIncoming(ctx).Get(SetJwtHeader)
	if val != "" {
		splits := strings.SplitN(val, " ", 2)
		if len(splits) >= 2 && strings.ToLower(splits[0]) == strings.ToLower(JwtName) {
			newBearer = splits[1]
		}
	}
	return bearer, newBearer
}

func UnverifiedClaimFromBearers(bearer, newBearer []string) (*Claims, []error) {
	validBearerClaim, bearerErrorList := ParseUnverifiedClaimsFromJwtStrings(bearer)
	validNewBearerClaim, newBearerErrorList := ParseUnverifiedClaimsFromJwtStrings(newBearer)
	if len(newBearerErrorList) > 0 || len(bearerErrorList) > 0 {
		//fishy Should not have multiple newBearers
	}
	// Take the new bearer if possible.
	if validNewBearerClaim != nil {
		return validNewBearerClaim, nil
	} else if validBearerClaim != nil {
		return validBearerClaim, nil
	} else {
		return nil, append(bearerErrorList, newBearerErrorList...)
	}
}

func ParseUnverifiedClaimsFromJwtStrings(jwtStrings []string) (validClaim *Claims, errList []error) {
	validClaim, _, errList = ParseUnverifiedClaimsFromJwtStringsRaw(jwtStrings)
	return
}

// ParseUnverifiedClaimsFromJwtStringsRaw will return the raw (unmarshaled) jwt in addition to the valid claim.
func ParseUnverifiedClaimsFromJwtStringsRaw(jwtStrings []string) (validClaim *Claims, raw string, errList []error) {
	for _, jwtString := range jwtStrings {
		claims := &Claims{}
		parser := &jwt.Parser{}
		_, _, err := parser.ParseUnverified(jwtString, claims)

		// We use the most recent token
		if err != nil {
			errList = append(errList, err)
		} else {
			if validClaim == nil || issuedAfter(claims, validClaim) {
				validClaim = claims
				raw = jwtString
			}
		}
	}
	return
}

// GetAccountID will return the account ID from the context.
func GetAccountID(ctx context.Context) (string, error) {
	accountID := ""
	claims, ok := UnverifiedClaimsFromContext(ctx)
	if ok {
		accountID = claims.AccountId
	}
	if !ok || accountID == "" {
		return "", errMissingField
	}
	return accountID, nil
}

// GetCompartmentID will return the compartment ID from the context.
// Defaults to empty if compartment ID claim is not present in the JWT.
func GetCompartmentID(ctx context.Context) (string, bool) {
	compartmentID := ""
	claims, ok := UnverifiedClaimsFromContext(ctx)
	if ok {
		compartmentID = claims.CompartmentID
	}
	return compartmentID, ok
}

// GetAccountAndCompartmentID will return the account ID and compartment ID from the context.
// Defaults to empty compartment if compartment ID claim is not present in the JWT.
func GetAccountAndCompartmentID(ctx context.Context) (string, string, error) {
	accountID := ""
	compartmentID := ""
	claims, ok := UnverifiedClaimsFromContext(ctx)
	if ok {
		accountID = claims.AccountId
		compartmentID = claims.CompartmentID
	}
	if !ok || accountID == "" {
		return "", "", errMissingField
	}
	return accountID, compartmentID, nil
}

// issuedAfter reports whether a was issued after b; a missing iat counts as zero.
func issuedAfter(a, b *Claims) bool {
	var ai, bi int64
	if a.IssuedAt != nil {
		ai = a.IssuedAt.Unix()
	}
	if b.IssuedAt != nil {
		bi = b.IssuedAt.Unix()
	}
	return ai > bi
}
