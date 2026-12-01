package request

import (
	"errors"
	"strings"
)

// ErrBearerTokenEmpty is returned when an Authorization header carries a
// "Bearer" scheme but no token after it. The extraction must abort instead of
// returning an empty string, otherwise chained extractors could silently fall
// back to a token supplied in the request body.
var ErrBearerTokenEmpty = errors.New("bearer token in Authorization header is empty")

// Strips 'Bearer ' prefix from bearer token string
func stripBearerPrefixFromTokenString(tok string) (string, error) {
	// Should be a bearer token. A header that only carries the scheme with
	// nothing after it is invalid: return an error so that a chained extractor
	// aborts instead of falling back to a token supplied elsewhere (e.g. the
	// request body).
	if len(tok) >= 7 && strings.EqualFold(tok[:7], "bearer ") {
		if strings.TrimSpace(tok[7:]) == "" {
			return "", ErrBearerTokenEmpty
		}
		return tok[7:], nil
	}
	return tok, nil
}

// AuthorizationHeaderExtractor extracts a bearer token from Authorization header
// Uses PostExtractionFilter to strip "Bearer " prefix from header
var AuthorizationHeaderExtractor = &PostExtractionFilter{
	HeaderExtractor{"Authorization"},
	stripBearerPrefixFromTokenString,
}

// OAuth2Extractor used to combine the Authorization header and the
// 'access_token' request argument into a single extractor. That implicit
// combination is unsafe: a cross-site HTML form can submit an 'access_token'
// field in the request body, so an authenticated user can be made to act with
// an attacker-controlled token (token fixation). The token source must instead
// be chosen explicitly by the caller, so this extractor is deprecated.
//
// Use one of the mutually exclusive extractors instead:
//
//   - AuthorizationHeaderExtractor (or BearerExtractor) for an
//     "Authorization: Bearer <token>" header, or
//   - ArgumentExtractor{"access_token"} when an access token in the request
//     arguments is explicitly required (RFC 6750 section 2.3).
//
// If both sources really need to be supported, opt in explicitly and
// deliberately with:
//
//	MultiExtractor{AuthorizationHeaderExtractor, ArgumentExtractor{"access_token"}}
//
// Deprecated: the implicit header/argument fallback allows cross-site form
// token fixation; select an explicit extractor instead.
var OAuth2Extractor = &MultiExtractor{
	AuthorizationHeaderExtractor,
	ArgumentExtractor{"access_token"},
}
