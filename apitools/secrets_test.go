package apitools

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestASecretInTheArgumentsIsRefusedAndNotRepeated(t *testing.T) {
	const (
		marker = "hunter2-never-repeat"
		jwt    = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9P"
	)
	for name, scenario := range map[string]struct{ tool, arguments, field string }{
		"marked field":     {ToolWrite, `{"operation": "orders-create", "mode": "dry-run", "body": {"item": "tea", "password": "` + marker + `"}}`, "body.password"},
		"name in free map": {ToolWrite, `{"operation": "orders-create", "mode": "confirm", "body": {"item": "tea", "extra": {"a": [{"api_key": "` + marker + `"}]}}}`, "body.extra.a[].api_key"},
		"undeclared field": {ToolWrite, `{"operation": "orders-create", "mode": "confirm", "body": {"clientSecret": "` + marker + `"}}`, "body.clientSecret"},
		"header":           {ToolRead, `{"operation": "orders-list", "headers": {"Authorization": "` + marker + `"}}`, "header.authorization"},
		"joined name":      {ToolWrite, `{"operation": "orders-create", "mode": "confirm", "body": {"item": "tea", "extra": {"PGPASSWORD": "` + marker + `"}}}`, "body.extra.PGPASSWORD"},
		"query":            {ToolRead, `{"operation": "orders-list", "query": {"access_token": "` + marker + `"}}`, "query.access_token"},
		"value":            {ToolWrite, `{"operation": "orders-create", "mode": "confirm", "body": {"item": "` + jwt + `"}}`, "body.item"},
		"name is a secret": {ToolWrite, `{"operation": "orders-create", "mode": "confirm", "body": {"item": "tea", "` + jwt + `": 1}}`, "body"},
		"text":             {ToolWrite, `{"operation": "prices-import", "mode": "confirm", "text": "-----BEGIN RSA PRIVATE KEY----- ` + marker + `"}`, "body"},
		"base64":           {ToolWrite, `{"operation": "prices-import", "mode": "confirm", "base64": "LS0tLS1CRUdJTiBQUklWQVRFIEtFWS0tLS0t"}`, "base64"},
	} {
		t.Run(name, func(t *testing.T) {
			s := openShop(t, shopHost())
			refusal := s.refused(t, scenario.tool, scenario.arguments, CategorySecret)
			if _, isNamed := refusal.Fields[scenario.field]; !isNamed {
				t.Errorf("fields = %v, want %s", refusal.Fields, scenario.field)
			}
			if text, _ := s.raw(t, scenario.tool, scenario.arguments); strings.Contains(text, marker) || strings.Contains(text, jwt) {
				t.Errorf("the secret came back: %s", text)
			}
			s.sentNothing(t)
		})
	}
	s := openShop(t, shopHost())
	if text, _ := s.raw(t, ToolRead, `{"operation": "orders-list", "`+jwt+`": 1}`); strings.Contains(text, jwt) {
		t.Errorf("the name of an unknown argument came back: %s", text)
	}
}

func TestAnswersShowDeclaredFieldsOnly(t *testing.T) {
	s := openShop(t, shopHost())
	s.reply.Body = []byte(`{"total": 1, "internal": true, "orders": [{
		"id": "o1", "hook": "https://hook.example/x", "surprise": 1,
		"customer": {"name": "Bo", "accessToken": "t1", "tokenLimit": 5},
		"labels": {"color": "red", "apiKey": "t2"},
		"details": {"size": "L", "deep": [{"client_secret": "t3", "hasPassword": true, "maxTokens": 10, "tokenId": "id", "PGPASSWORD": "t6", "apiKey2": "t7"}]},
		"parts": [{"id": "p1", "hook": "https://hook.example/y", "customer": {"accessToken": "t4"}, "parts": [{"id": "p2", "customer": {"accessToken": "t5", "name": "Cy"}}]}]
	}]}`)
	var shown shownAnswer
	s.call(t, ToolRead, `{"operation": "orders-list"}`, &shown)
	const want = `{"orders":[{"customer":{"name":"Bo","tokenLimit":5},"details":{"deep":[{"PGPASSWORD":"[removed]","apiKey2":"[removed]","client_secret":"[removed]","hasPassword":true,` +
		`"maxTokens":10,"tokenId":"id"}],"size":"L"},"id":"o1","labels":{"apiKey":"[removed]","color":"red"},` +
		`"parts":[{"customer":{},"id":"p1","parts":[{"customer":{"name":"Cy"},"id":"p2"}]}]}],"total":1}`
	if answer, _ := json.Marshal(shown.Answer); string(answer) != want {
		t.Errorf("answer = %s\nwant     %s", answer, want)
	}
	if strings.Join(shown.Omitted, " ") != "orders[].customer.accessToken orders[].hook" || shown.Undeclared != 2 {
		t.Errorf("omitted %v, undeclared %d", shown.Omitted, shown.Undeclared)
	}
}

func TestRefusalsOfTheAPI(t *testing.T) {
	s := openShop(t, shopHost())
	s.reply = &Reply{Status: 409, RequestID: "r1", ContentType: "text/html", Body: []byte("<h1>stack trace</h1>")}
	if refusal := s.refused(t, ToolRead, `{"operation": "orders-list"}`, CategoryRefused); refusal.Status != 409 || refusal.RequestID != "r1" {
		t.Fatalf("refusal = %+v", refusal)
	}
	if text, _ := s.raw(t, ToolRead, `{"operation": "orders-list"}`); strings.Contains(text, "stack trace") {
		t.Fatalf("an unknown answer was shown: %s", text)
	}
	s.reply.Refusal = &Refusal{
		Category: "limit_reached", Message: "Ten orders a day.", RetryAt: "2026-01-02T00:00:00Z",
		Fields: map[string]string{"body.apiKey": "abc is wrong", "body.item": "is sold out"},
	}
	refusal := s.refused(t, ToolRead, `{"operation": "orders-list"}`, "limit_reached")
	if refusal.Status != 409 || refusal.RequestID != "r1" || refusal.RetryAt == "" || refusal.Message != "Ten orders a day." ||
		refusal.Fields["body.apiKey"] != removed || refusal.Fields["body.item"] != "is sold out" {
		t.Fatalf("refusal = %+v", refusal)
	}
}

func TestSecretNames(t *testing.T) {
	for _, name := range []string{
		"password", "newPassword", "client_secret", "clientSecret", "API-Key", "apiKey", "accessToken", "accesstoken", "refresh_tokens",
		"Authorization", "Set-Cookie", "signingKeys", "privateKeyPem", "totpCode", "databaseDSN", "credentials", "HTTPBearer",
		"PGPASSWORD", "clientsecret", "password2", "apiKey2", "DB_PASSWORD", "dbpassword", "secretkey", "SECRETKEY", "webhookSecret1", "authToken2",
		"SMTPPASS", "smtp_pass", "MYSQL_PWD", "dbpwd", "PassWord", "api_key_2", "APIKEY2", "AWSSECRETACCESSKEY", "tokenvalue", "databasedsn", "accesskeys",
	} {
		if !SecretName(name) {
			t.Errorf("%s was not taken for a secret", name)
		}
	}
	for _, name := range []string{
		"id", "key", "publicKey", "idempotencyKey", "tokenId", "secretName", "passwordUpdatedAt", "credentialIds", "monkey", "tokenizer", "",
		"pass", "bypass", "compass", "boarding", "keyword", "sessionKeyword", "tokenId2", "secretary", "tokenization", "2",
	} {
		if SecretName(name) {
			t.Errorf("%s was taken for a secret", name)
		}
	}
}
