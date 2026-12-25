package apitools

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"mime/multipart"
	"strings"
	"testing"
	"time"
)

const refund = `{"operation": "refunds-create", "mode": "confirm", "path": {"orderId": "o1"}}`

func TestEachToolRefusesTheOtherEffect(t *testing.T) {
	s := openShop(t, shopHost())
	s.refused(t, ToolRead, `{"operation": "refunds-create", "path": {"orderId": "o1"}}`, CategoryWrongTool)
	s.refused(t, ToolWrite, `{"operation": "orders-list", "mode": "confirm"}`, CategoryWrongTool)
	s.sentNothing(t)
}

func TestDryRunShowsTheRequestAndSendsNothing(t *testing.T) {
	s := openShop(t, shopHost())
	var shown preview
	s.call(t, ToolWrite, `{"operation": "orders-create", "mode": "dry-run", "query": {"allShops": true},
		"body": {"item": "tea <1>", "lines": [{"item": "cup"}]}}`, &shown)
	const body = `{"item":"tea <1>","lines":[{"item":"cup","shop":"corner"}],"madeBy":"assistant","shop":"corner"}`
	if string(shown.Body) != body || shown.Path != "/orders?allShops=true" || shown.Method != "POST" || shown.Sent ||
		shown.ActingFor != "Corner Shop" || shown.Ask != "every shop" || shown.Scope != "platform" ||
		shown.Permission != "orders.write" || shown.Allowed != AllowedNotKnown || shown.Headers[idempotencyHeader] != "made new for each confirm" {
		t.Fatalf("preview = %+v, body %s", shown, shown.Body)
	}
	s.call(t, ToolWrite, strings.Replace(refund, "confirm", "dry-run", 1), &shown)
	s.sentNothing(t)
	if len(s.asked) != 0 {
		t.Fatal("a dry run asked for an approval")
	}
}

func TestConfirmSendsOnce(t *testing.T) {
	s := openShop(t, shopHost())
	s.reply = &Reply{Status: 201, ContentType: "application/json", Body: []byte(`{"id": "o1", "hook": "h"}`)}
	var shown shownAnswer
	s.call(t, ToolWrite, `{"operation": "orders-create", "mode": "confirm", "body": {"item": "tea"}}`, &shown)
	if len(s.sent) != 1 || len(s.asked) != 0 || len(s.sent[0].Header.Get(idempotencyHeader)) != 36 || !s.sent[0].MadeIdempotencyKey {
		t.Fatalf("sent %d, asked %d", len(s.sent), len(s.asked))
	}
	if answer, _ := json.Marshal(shown.Answer); string(answer) != `{"id":"o1"}` || shown.Status != 201 || shown.Omitted[0] != "hook" {
		t.Fatalf("answer = %+v", shown)
	}
}

func TestAnApprovalIsNeededForEveryCallThatAsks(t *testing.T) {
	expires := time.Date(2026, 1, 2, 3, 4, 5, 6, time.UTC)
	for name, scenario := range map[string]struct {
		decision  Decision
		category  string
		arguments string
	}{
		"no answer of the Host": {Decision{}, CategoryApprovalDenied, refund},
		"unknown answer":        {Decision{Verdict: "yes"}, CategoryApprovalDenied, refund},
		"waiting nowhere":       {Decision{Verdict: Waiting}, CategoryApprovalDenied, refund},
		"denied":                {Decision{Verdict: Denied}, CategoryApprovalDenied, refund},
		"waiting":               {Decision{Verdict: Waiting, URL: "https://shop.example/approvals/1", ExpiresAt: expires}, CategoryApprovalNeeded, refund},
		"by argument": {Decision{Verdict: Waiting, URL: "https://shop.example/approvals/1", ExpiresAt: expires}, CategoryApprovalNeeded,
			`{"operation": "orders-create", "mode": "confirm", "query": {"allShops": true}, "body": {"item": "tea"}}`},
	} {
		t.Run(name, func(t *testing.T) {
			s := openShop(t, shopHost())
			s.decision = scenario.decision
			refusal := s.refused(t, ToolWrite, scenario.arguments, scenario.category)
			s.sentNothing(t)
			if refusal.Category == CategoryApprovalNeeded && (refusal.ApproveAt != s.decision.URL || refusal.ExpiresAt.Unix() != expires.Unix()) {
				t.Fatalf("refusal = %+v", refusal)
			}
		})
	}
	s := openShop(t, shopHost())
	s.decision = Decision{Verdict: Approved}
	s.call(t, ToolWrite, refund, &shownAnswer{})
	if len(s.sent) != 1 || len(s.asked) != 1 || s.asked[0] != s.sent[0] {
		t.Fatal("the approved call was not the one that was sent")
	}
}

func TestFingerprintChangesWithEveryArgument(t *testing.T) {
	s := openShop(t, shopHost())
	seen := map[string]string{}
	print := func(shop, arguments string) string {
		s.access.Fill = map[string]string{"shop": shop}
		s.sent = nil
		s.call(t, ToolWrite, `{"operation": "orders-create", "mode": "confirm", `+arguments+`}`, &shownAnswer{})
		return s.sent[0].Fingerprint
	}
	for _, arguments := range []string{
		`"body": {"item": "tea"}`, `"body": {"item": "tea", "count": 2}`, `"query": {"allShops": false}, "body": {"item": "tea"}`,
		`"headers": {"idempotency-key": "k"}, "body": {"item": "tea"}`,
	} {
		found := print("corner", arguments)
		if before, isSeen := seen[found]; isSeen {
			t.Errorf("%s and %s have one fingerprint", before, arguments)
		}
		seen[found] = arguments
		if print("corner", arguments) != found {
			t.Errorf("%s: a new idempotency key changed the fingerprint", arguments)
		}
		if print("north", arguments) == found {
			t.Errorf("%s: another shop has the same fingerprint", arguments)
		}
	}
}

func TestAChangeWithoutAClearAnswerIsNotCalledAFailure(t *testing.T) {
	const create = `{"operation": "orders-create", "mode": "confirm", "body": {"item": "tea"}}`
	s := openShop(t, shopHost())
	s.reply, s.err = nil, errors.New("connection to 10.0.0.7 lost")
	if refusal := s.refused(t, ToolWrite, create, CategoryUnclear); strings.Contains(refusal.Message, "10.0.0.7") {
		t.Fatal("the text of an internal error reached the caller")
	}
	s.reply, s.err = &Reply{Status: 502, RequestID: "r1"}, nil
	if refusal := s.refused(t, ToolWrite, create, CategoryUnclear); refusal.RequestID != "r1" {
		t.Fatalf("refusal = %+v", refusal)
	}
	for _, reply := range []*Reply{
		{Status: 201, ContentType: "application/json", Body: []byte(`{"id`)},
		{Status: 201, ContentType: "application/json", Body: []byte(`{"id": "o`), IsCut: true},
	} {
		s.reply = reply
		var shown shownAnswer
		s.call(t, ToolWrite, create, &shown)
		if !strings.Contains(shown.Note, "The change was accepted") {
			t.Fatalf("answer = %+v", shown)
		}
	}
}

func TestFilesAndTexts(t *testing.T) {
	s := openShop(t, shopHost())
	logo := base64.StdEncoding.EncodeToString([]byte("\x89PNG"))
	s.call(t, ToolWrite, `{"operation": "logo-set", "mode": "confirm", "base64": "`+logo+`", "contentType": "image/png", "body": {"alt": "A cup"}}`, &shownAnswer{})
	_, parameters, err := mime.ParseMediaType(s.sent[0].Header.Get("Content-Type"))
	if err != nil {
		t.Fatal(err)
	}
	form := multipart.NewReader(strings.NewReader(string(s.sent[0].Body)), parameters["boundary"])
	for _, want := range []struct{ field, file, contentType, text string }{{"alt", "", "", "A cup"}, {"logo", "shop-logo", "image/png", "\x89PNG"}} {
		part, err := form.NextPart()
		if err != nil {
			t.Fatal(err)
		}
		text, err := io.ReadAll(part)
		if err != nil || part.FormName() != want.field || part.FileName() != want.file ||
			part.Header.Get("Content-Type") != want.contentType || string(text) != want.text {
			t.Fatalf("part %s %s %v = %q (%v)", part.FormName(), part.FileName(), part.Header, text, err)
		}
	}
	s.call(t, ToolWrite, `{"operation": "prices-import", "mode": "confirm", "text": "tea,1\n"}`, &shownAnswer{})
	if call := s.sent[1]; string(call.Body) != "tea,1\n" || call.Header.Get("Content-Type") != "text/csv" {
		t.Fatalf("sent %q as %v", call.Body, call.Header)
	}
}

func TestRequestsHaveALimit(t *testing.T) {
	s := openShop(t, shopHost())
	s.refused(t, ToolWrite, `{"operation": "orders-create", "mode": "confirm", "body": {"item": "`+strings.Repeat("x", MaxRequestBytes)+`"}}`, CategoryTooLarge)
	s.refused(t, ToolWrite, `{"operation": "prices-import", "mode": "confirm", "text": "`+strings.Repeat("x", 300_001)+`"}`, CategoryTooLarge)
	s.sentNothing(t)
	s.call(t, ToolWrite, `{"operation": "prices-import", "mode": "confirm", "text": "`+strings.Repeat("x", 299_000)+`"}`, &shownAnswer{})
}

func TestWhatACallerMayNotDoIsNotSent(t *testing.T) {
	s := openShop(t, shopHost())
	// An operation that the caller may not know of looks like one that does not exist.
	hidden := s.refused(t, ToolWrite, `{"operation": "shops-close", "mode": "confirm", "path": {"shop": "north"}}`, CategoryNotFound)
	unknown := s.refused(t, ToolWrite, `{"operation": "no-such", "mode": "confirm"}`, CategoryNotFound)
	if hidden.Message != unknown.Message {
		t.Fatalf("%q tells that the operation exists", hidden.Message)
	}
	if refusal := s.refused(t, ToolWrite, `{"operation": "keys-create", "mode": "confirm"}`, CategoryElsewhere); refusal.Next != "Open Settings, then Keys." {
		t.Fatalf("refusal = %+v", refusal)
	}
	s.access.Allows = func(*Operation) Allowed { return AllowedNo }
	if refusal := s.refused(t, ToolRead, `{"operation": "orders-list"}`, CategoryNotAllowed); !strings.Contains(refusal.Next, "orders.read") {
		t.Fatalf("refusal = %+v", refusal)
	}
	s.access.Allows, s.access.Fill = nil, nil
	if refusal := s.refused(t, ToolRead, `{"operation": "orders-list"}`, CategoryNotAllowed); refusal.Next != "Choose a shop first." {
		t.Fatalf("refusal = %+v", refusal)
	}
	s.access.Sees = nil
	s.refused(t, ToolRead, `{"operation": "orders-list"}`, CategoryNotFound)
	s.sentNothing(t)
}

func TestFourCallsAtOncePerCaller(t *testing.T) {
	host := shopHost()
	host.hold, host.arrived = make(chan struct{}), make(chan struct{}, CallsAtOnce)
	s := openShop(t, host)
	const read = `{"operation": "orders-export", "body": {"year": 2026}}`
	finished := make(chan bool, CallsAtOnce)
	for range CallsAtOnce {
		go func() {
			_, isError := s.raw(t, ToolRead, read)
			finished <- isError
		}()
	}
	for range CallsAtOnce {
		<-host.arrived
	}
	s.refused(t, ToolRead, read, CategoryBusy)
	s.refused(t, ToolWrite, refund, CategoryBusy)
	if len(host.asked) != 0 {
		t.Fatal("a call that cannot be sent used up an approval")
	}
	close(host.hold)
	for range CallsAtOnce {
		if <-finished {
			t.Fatal("one of the first calls was refused")
		}
	}
	host.hold = nil
	s.call(t, ToolRead, read, &shownAnswer{})
}

func TestCallersDoNotShareTheirPlaces(t *testing.T) {
	open := &openCalls{}
	for range CallsAtOnce {
		if _, ok := open.start("ann"); !ok {
			t.Fatal("ann has too few places")
		}
	}
	done, ok := open.start("bob")
	if !ok {
		t.Fatal("ann took the place of bob")
	}
	done()
	if _, isKept := open.count["bob"]; isKept {
		t.Fatal("a caller without open calls is still counted")
	}
}

func TestTheRuleOfTheHostComesBeforeEverything(t *testing.T) {
	const everyShop = `{"operation": "orders-create", "mode": "MODE", "query": {"allShops": true}, "body": {"item": "tea"}}`
	for _, mode := range []string{modeDryRun, modeConfirm} {
		s := openShop(t, shopHost())
		s.access.Check = func(call *Call) *Refusal {
			if call.Scope != "platform" || call.Path != "/orders" || call.Fingerprint == "" {
				t.Errorf("checked %s with scope %q and fingerprint %q", call.Path, call.Scope, call.Fingerprint)
			}
			return refuse(CategoryNotAllowed, "Only this shop.")
		}
		refusal := s.refused(t, ToolWrite, strings.Replace(everyShop, "MODE", mode, 1), CategoryNotAllowed)
		if refusal.Message != "Only this shop." || len(s.asked) != 0 {
			t.Errorf("%s: refusal = %+v, asked %d", mode, refusal, len(s.asked))
		}
		s.sentNothing(t)
	}
	s := openShop(t, shopHost())
	s.access.Check = func(*Call) *Refusal { return refuse(CategoryNotAllowed, "Closed.") }
	s.refused(t, ToolRead, `{"operation": "orders-list"}`, CategoryNotAllowed)
	s.access.Check = func(*Call) *Refusal { return nil }
	s.call(t, ToolRead, `{"operation": "orders-list"}`, &shownAnswer{})
}
