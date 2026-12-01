package request

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

var extractorTestTokenA = "A"
var extractorTestTokenB = "B"

var extractorTestData = []struct {
	name      string
	extractor Extractor
	headers   map[string]string
	query     url.Values
	body      string
	token     string
	err       error
}{
	{
		name:      "simple header",
		extractor: HeaderExtractor{"Foo"},
		headers:   map[string]string{"Foo": extractorTestTokenA},
		query:     nil,
		token:     extractorTestTokenA,
		err:       nil,
	},
	{
		name:      "simple argument",
		extractor: ArgumentExtractor{"token"},
		headers:   map[string]string{},
		query:     url.Values{"token": {extractorTestTokenA}},
		token:     extractorTestTokenA,
		err:       nil,
	},
	{
		name: "multiple extractors",
		extractor: MultiExtractor{
			HeaderExtractor{"Foo"},
			ArgumentExtractor{"token"},
		},
		headers: map[string]string{"Foo": extractorTestTokenA},
		query:   url.Values{"token": {extractorTestTokenB}},
		token:   extractorTestTokenA,
		err:     nil,
	},
	{
		// An explicit MultiExtractor must keep preferring the header over the
		// form argument, even when the request carries both.
		name: "multiple extractors prefer header over body",
		extractor: MultiExtractor{
			HeaderExtractor{"Foo"},
			ArgumentExtractor{"token"},
		},
		headers: map[string]string{"Foo": extractorTestTokenA},
		query:   nil,
		body:    "token=" + extractorTestTokenB,
		token:   extractorTestTokenA,
		err:     nil,
	},
	{
		// For urlencoded forms the body value is parsed before the query value,
		// so the body-provided token wins.
		name:      "argument extractor body before query",
		extractor: ArgumentExtractor{"token"},
		headers:   map[string]string{},
		query:     url.Values{"token": {extractorTestTokenB}},
		body:      "token=" + extractorTestTokenA,
		token:     extractorTestTokenA,
		err:       nil,
	},
	{
		name:      "simple miss",
		extractor: HeaderExtractor{"This-Header-Is-Not-Set"},
		headers:   map[string]string{"Foo": extractorTestTokenA},
		query:     nil,
		token:     "",
		err:       ErrNoTokenInRequest,
	},
	{
		name:      "filter",
		extractor: AuthorizationHeaderExtractor,
		headers:   map[string]string{"Authorization": "Bearer " + extractorTestTokenA},
		query:     nil,
		token:     extractorTestTokenA,
		err:       nil,
	},
}

func TestExtractor(t *testing.T) {
	// Bearer token request
	for _, data := range extractorTestData {
		// Make request from test struct
		r := makeExampleRequest("POST", "/", data.headers, data.query, data.body)

		// Test extractor
		token, err := data.extractor.ExtractToken(r)
		if token != data.token {
			t.Errorf("[%v] Expected token '%v'.  Got '%v'", data.name, data.token, token)
			continue
		}
		if err != data.err {
			t.Errorf("[%v] Expected error '%v'.  Got '%v'", data.name, data.err, err)
			continue
		}
	}
}

func makeExampleRequest(method, path string, headers map[string]string, urlArgs url.Values, body ...string) *http.Request {
	var bodyReader io.Reader
	if len(body) > 0 && body[0] != "" {
		bodyReader = strings.NewReader(body[0])
	}
	r, _ := http.NewRequest(method, fmt.Sprintf("%v?%v", path, urlArgs.Encode()), bodyReader)
	if bodyReader != nil {
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	for k, v := range headers {
		r.Header.Set(k, v)
	}
	return r
}

func TestAuthorizationHeaderExtractorRejectsEmptyBearerToken(t *testing.T) {
	// "Bearer " with nothing after the scheme must be rejected instead of being
	// treated as a missing header, otherwise a chained extractor could silently
	// fall back to a token supplied in the request body.
	r := makeExampleRequest(
		"POST",
		"/",
		map[string]string{"Authorization": "Bearer "},
		nil,
		"access_token="+extractorTestTokenB,
	)

	token, err := AuthorizationHeaderExtractor.ExtractToken(r)
	if err != ErrBearerTokenEmpty {
		t.Errorf("Expected ErrBearerTokenEmpty for empty bearer token, got token %q and error %v", token, err)
	}
	if token != "" {
		t.Errorf("Expected empty token for empty bearer token, got %q", token)
	}
}

func TestExplicitMultiExtractorStopsOnEmptyBearerToken(t *testing.T) {
	explicit := MultiExtractor{
		AuthorizationHeaderExtractor,
		ArgumentExtractor{"access_token"},
	}
	r := makeExampleRequest(
		"POST",
		"/",
		map[string]string{"Authorization": "Bearer "},
		nil,
		"access_token="+extractorTestTokenA,
	)

	token, err := explicit.ExtractToken(r)
	if err != ErrBearerTokenEmpty {
		t.Errorf("Expected ErrBearerTokenEmpty to abort the chain, got token %q and error %v", token, err)
	}
	if token != "" {
		t.Errorf("Expected the body token to be ignored, got %q", token)
	}
}

func TestArgumentExtractorMalformedMultipartReturnsError(t *testing.T) {
	// A multipart body that cannot be parsed must surface an error rather than
	// silently degrading to URL arguments.
	r := httptest.NewRequest(
		"POST",
		"/?token="+extractorTestTokenB,
		strings.NewReader("--X\r\nContent-Disposition: form-data; name=\"token\"\r\n\r\nbroken"),
	)
	r.Header.Set("Content-Type", "multipart/form-data; boundary=OTHER")

	token, err := ArgumentExtractor{"token"}.ExtractToken(r)
	if err == nil {
		t.Errorf("Expected a parse error for a malformed multipart body, got token %q", token)
	}
	if token != "" {
		t.Errorf("Expected no token on a malformed body, got %q", token)
	}
}

func TestBearerExtractor(t *testing.T) {
	request := makeExampleRequest("POST", "https://example.com/", map[string]string{"Authorization": "Bearer ToKen"}, nil)
	token, err := BearerExtractor{}.ExtractToken(request)
	if err != nil || token != "ToKen" {
		t.Errorf("ExtractToken did not return token, returned: %v, %v", token, err)
	}

	request = makeExampleRequest("POST", "https://example.com/", map[string]string{"Authorization": "Bearo ToKen"}, nil)
	token, err = BearerExtractor{}.ExtractToken(request)
	if err == nil || token != "" {
		t.Errorf("ExtractToken did not return error, returned: %v, %v", token, err)
	}

	request = makeExampleRequest("POST", "https://example.com/", map[string]string{"Authorization": "BeArEr HeLO"}, nil)
	token, err = BearerExtractor{}.ExtractToken(request)
	if err != nil || token != "HeLO" {
		t.Errorf("ExtractToken did not return token, returned: %v, %v", token, err)
	}
}
