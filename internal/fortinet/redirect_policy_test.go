package fortinet

import (
	"errors"
	"net/http"
	"testing"
)

func TestApplianceHTTPClientDisablesRedirectFollowing(t *testing.T) {
	client, err := newTLSHTTPClient("test", "", false)
	if err != nil {
		t.Fatal(err)
	}
	if client.CheckRedirect == nil {
		t.Fatal("appliance client must override the default redirect policy")
	}
	if err := client.CheckRedirect(&http.Request{}, nil); !errors.Is(err, http.ErrUseLastResponse) {
		t.Fatalf("redirect policy returned %v, want http.ErrUseLastResponse", err)
	}
}
