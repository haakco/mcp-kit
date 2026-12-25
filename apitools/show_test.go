package apitools

import (
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
)

func orderID(number int) string { return fmt.Sprintf("o%d", number) }

func orders(sizes ...int) []byte {
	rows := make([]string, len(sizes))
	for i, size := range sizes {
		rows[i] = fmt.Sprintf(`{"id": %q, "note": %q}`, orderID(i), strings.Repeat("é", size/2))
	}
	return []byte(`{"total": 7, "nextCursor": "page2", "orders": [` + strings.Join(rows, ",") + `]}`)
}

type orderPage struct {
	Answer struct {
		Orders []struct {
			ID   string `json:"id"`
			Note string `json:"note"`
		} `json:"orders"`
		Total      int    `json:"total"`
		NextCursor string `json:"nextCursor"`
	} `json:"answer"`
	Text    string       `json:"text"`
	Skipped []skippedRow `json:"skippedRows"`
	More    *moreRows    `json:"more"`
}

func readArgumentsText(t *testing.T, operation string, maxBytes int, position string, fields ...string) string {
	t.Helper()
	text, err := json.Marshal(map[string]any{"operation": operation, "maxBytes": maxBytes, "position": position, "fields": fields})
	if err != nil {
		t.Fatal(err)
	}
	return string(text)
}

// Whatever the sizes are, a caller who follows position sees each row once, and the API's cursor only at the end.
func TestALongListGivesEveryRowOnce(t *testing.T) {
	random := rand.New(rand.NewPCG(1, 2))
	for round := range 40 {
		sizes := make([]int, 1+random.IntN(60))
		for i := range sizes {
			sizes[i] = random.IntN(700)
			if random.IntN(12) == 0 {
				sizes[i] = 5000 + random.IntN(100)
			}
		}
		s := openShop(t, shopHost())
		s.reply.Body = orders(sizes...)
		limit := minReadBytes + random.IntN(3000)
		seen := []string{}
		for position, parts := "", 0; ; parts++ {
			var page orderPage
			s.call(t, ToolRead, readArgumentsText(t, "orders-list", limit, position), &page)
			if size := jsonSize(page.Answer); size > limit+len(`,"nextCursor":""`) {
				t.Fatalf("round %d: a part has %d bytes, the limit is %d", round, size, limit)
			}
			for _, order := range page.Answer.Orders {
				seen = append(seen, order.ID)
			}
			for _, skipped := range page.Skipped {
				seen = append(seen, orderID(skipped.Row-1))
			}
			if page.Answer.Total != 7 || (page.More == nil) != (page.Answer.NextCursor == "page2") || parts > len(sizes) {
				t.Fatalf("round %d part %d: %+v", round, parts, page)
			}
			if page.More == nil {
				break
			}
			position = page.More.Position
		}
		want := make([]string, len(sizes))
		for i := range want {
			want[i] = orderID(i)
		}
		slices.Sort(want)
		if slices.Sort(seen); !slices.Equal(seen, want) {
			t.Fatalf("round %d: saw %v, want %v", round, seen, want)
		}
	}
}

func TestAChangedListStartsAgain(t *testing.T) {
	s := openShop(t, shopHost())
	s.reply.Body = orders(400, 400, 400, 400)
	var page orderPage
	s.call(t, ToolRead, readArgumentsText(t, "orders-list", minReadBytes, ""), &page)
	next := readArgumentsText(t, "orders-list", minReadBytes, page.More.Position)
	// A later row may change. The last one that was shown may not.
	s.reply.Body = orders(400, 400, 400, 100, 100)
	s.call(t, ToolRead, next, &orderPage{})
	s.reply.Body = orders(300, 300, 300)
	s.refused(t, ToolRead, next, CategoryStartAgain)
	s.reply.Body = orders()
	s.refused(t, ToolRead, next, CategoryStartAgain)
	s.refused(t, ToolRead, readArgumentsText(t, "orders-list", minReadBytes, "next"), CategoryInvalid)
	s.refused(t, ToolRead, `{"operation": "orders-get", "path": {"orderId": "0195f0a0-0000-7000-8000-0448b2764cac"}, "position": "1.a"}`, CategoryInvalid)
}

func TestFieldsMakeRowsSmaller(t *testing.T) {
	s := openShop(t, shopHost())
	s.reply.Body = orders(3000, 3000, 3000)
	var page orderPage
	s.call(t, ToolRead, readArgumentsText(t, "orders-list", minReadBytes, "", "id", "customer.name"), &page)
	if len(page.Answer.Orders) != 3 || page.Answer.Orders[2].ID != "o2" || page.Answer.Orders[2].Note != "" || page.More != nil {
		t.Fatalf("page = %+v", page)
	}
	s.call(t, ToolRead, readArgumentsText(t, "orders-list", minReadBytes, "", "orders.id", "total"), &page)
	if len(page.Answer.Orders) != 3 || page.Answer.Total != 7 || page.Answer.NextCursor != "page2" {
		t.Fatalf("page = %+v", page)
	}
	if text, _ := s.raw(t, ToolRead, readArgumentsText(t, "orders-list", minReadBytes, "", "total")); !strings.Contains(text, `"answer":{"total":7}`) {
		t.Fatalf("answer = %s", text)
	}
	// A list that is missing stays missing instead of becoming empty.
	s.reply.Body = []byte(`{"orders": null, "total": 0}`)
	if text, _ := s.raw(t, ToolRead, readArgumentsText(t, "orders-list", minReadBytes, "", "id")); !strings.Contains(text, `"answer":{"orders":null,"total":0}`) {
		t.Fatalf("answer = %s", text)
	}
}

func TestAnAnswerThatIsNoListIsNotCut(t *testing.T) {
	s := openShop(t, shopHost())
	s.reply.Body = []byte(`{"id": "o1", "note": "` + strings.Repeat("x", 2000) + `", "customer": {"name": "Bo"}}`)
	const get = `{"operation": "orders-get", "path": {"orderId": "0195f0a0-0000-7000-8000-0448b2764cac"}, "maxBytes": 1024`
	s.refused(t, ToolRead, get+`}`, CategoryTooLarge)
	if text, _ := s.raw(t, ToolRead, get+`, "fields": ["id", "customer.name"]}`); !strings.Contains(text, `"answer":{"customer":{"name":"Bo"},"id":"o1"}`) {
		t.Fatalf("answer = %s", text)
	}
}

// readAll follows position and joins the text of all parts, without the header of the later ones.
func (s *shop) readAll(t *testing.T, header string) (text string, parts int) {
	t.Helper()
	for position := ""; ; parts++ {
		var page orderPage
		s.call(t, ToolRead, readArgumentsText(t, "orders-export", minReadBytes, position), &page)
		body, hasHeader := strings.CutPrefix(page.Text, header)
		if !hasHeader {
			t.Fatalf("part %d has no header: %.60q", parts, page.Text)
		}
		text += body
		if page.More == nil {
			return text, parts + 1
		}
		position = page.More.Position
	}
}

func TestATableIsCutAtWholeRecords(t *testing.T) {
	s := openShop(t, shopHost())
	source, want := "id,hook,note,apiKey\n", ""
	for i := range 60 {
		source += fmt.Sprintf("%d,https://hook.example,\"two\nlines, %d\",k\n", i, i)
		want += fmt.Sprintf("%d,\"two\nlines, %d\"\n", i, i)
	}
	s.reply = &Reply{Status: 200, ContentType: "text/csv; charset=utf-8", Body: []byte("\ufeff" + source)}
	if text, parts := s.readAll(t, "id,note\n"); text != want || parts < 2 {
		t.Fatalf("%d parts gave %q", parts, text)
	}
	var shown shownAnswer
	s.call(t, ToolRead, `{"operation": "orders-export"}`, &shown)
	if strings.Join(shown.Omitted, " ") != "hook apiKey" {
		t.Fatalf("omitted = %v", shown.Omitted)
	}
}

func TestLinesAreCutWhole(t *testing.T) {
	s := openShop(t, shopHost())
	source, want := "", ""
	for i := range 60 {
		source += fmt.Sprintf("{\"note\": \"%d\", \"password\": \"p\"}\n", i)
		want += fmt.Sprintf("{\"note\":\"%d\",\"password\":\"[removed]\"}\n", i)
	}
	s.reply = &Reply{Status: 200, ContentType: "application/x-ndjson", Body: []byte(source)}
	if text, parts := s.readAll(t, ""); text != want || parts < 2 {
		t.Fatalf("%d parts gave %q", parts, text)
	}
	plain := strings.Repeat("a line of text\n", 200) + "the end"
	s.reply = &Reply{Status: 200, ContentType: "text/plain", Body: []byte(plain)}
	if text, parts := s.readAll(t, ""); text != plain || parts < 2 {
		t.Fatalf("%d parts gave %d bytes, want %d", parts, len(text), len(plain))
	}
}

func TestAnswersThatCannotBeShown(t *testing.T) {
	s := openShop(t, shopHost())
	const export = `{"operation": "orders-export"}`
	for contentType, note := range map[string]string{"image/png": "is a file (image/png, 3 bytes)", "application/json": "does not declare"} {
		s.reply = &Reply{Status: 200, ContentType: contentType, Body: []byte(`"a"`)}
		var shown shownAnswer
		if s.call(t, ToolRead, export, &shown); !strings.Contains(shown.Note, note) || shown.Answer != nil || shown.Text != "" {
			t.Errorf("%s: %+v", contentType, shown)
		}
	}
	s.reply = &Reply{Status: 204}
	var shown shownAnswer
	if s.call(t, ToolRead, export, &shown); shown.Status != 204 {
		t.Errorf("empty answer = %+v", shown)
	}
	s.reply = &Reply{Status: 200, ContentType: "text/csv", Body: []byte("\ufeff")}
	s.refused(t, ToolRead, export, CategoryUnavailable)
	s.reply = &Reply{Status: 200, ContentType: "text/plain", Body: []byte("a"), IsCut: true}
	s.refused(t, ToolRead, export, CategoryTooLarge)
	s.reply = nil
	s.refused(t, ToolRead, export, CategoryUnavailable)
	s = openCatalogue(t, shopHost(), broken(t, "orders-list", setIn("answer", "contentTypes", []string{"application/json", "text/csv"})))
	s.reply = &Reply{Status: 200, ContentType: "text/csv", Body: []byte("id\n1\n")}
	s.refused(t, ToolRead, `{"operation": "orders-list", "fields": ["id"]}`, CategoryInvalid)
}

func TestANextPageOutsideTheBodyComesAfterTheLastRow(t *testing.T) {
	s := openShop(t, shopHost())
	s.reply = &Reply{
		Status: 200, ContentType: "text/csv", NextPage: "p2",
		Body: []byte("id,name\n1," + strings.Repeat("a", 700) + "\n2," + strings.Repeat("b", 700) + "\n"),
	}
	var first, last shownAnswer
	s.call(t, ToolRead, `{"operation": "orders-export", "maxBytes": 1024}`, &first)
	if first.More == nil || first.NextPage != "" {
		t.Fatalf("the first part names the next page before every row was shown: %+v", first)
	}
	s.call(t, ToolRead, `{"operation": "orders-export", "maxBytes": 1024, "position": "`+first.More.Position+`"}`, &last)
	if last.More != nil || last.NextPage != "p2" {
		t.Fatalf("the last part = %+v, want the next page p2", last)
	}
}
