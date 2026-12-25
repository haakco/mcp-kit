package wordrank

import (
	"encoding/json"
	"math"
	"os"
	"slices"
	"testing"
)

// PostgreSQL ranks in float4, so its scores agree with these to about seven digits.
const scoreTolerance = 1e-6

type recipeMatch struct {
	ID    string  `json:"id"`
	Score float64 `json:"score"`
}

type recipe struct {
	Texts     []Document `json:"texts"`
	Questions []struct {
		Question   string        `json:"question"`
		OtherNames string        `json:"otherNames"`
		Matches    []recipeMatch `json:"matches"`
	} `json:"questions"`
}

func readRecipe(t *testing.T) *recipe {
	t.Helper()
	data, err := os.ReadFile("testdata/recipe.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases recipe
	if err := json.Unmarshal(data, &cases); err != nil {
		t.Fatal(err)
	}
	if len(cases.Texts) == 0 || len(cases.Questions) == 0 {
		t.Fatal("the recipe has no cases")
	}
	return &cases
}

// PostgreSQL made the scores of the recipe. Its own test runs the same file.
func TestRankFollowsTheSharedRecipe(t *testing.T) {
	cases := readRecipe(t)
	index := New(cases.Texts)
	for _, question := range cases.Questions {
		got := index.Rank(question.Question + " " + question.OtherNames)
		same := slices.EqualFunc(got, question.Matches, func(got Match, want recipeMatch) bool {
			return got.ID == want.ID && math.Abs(got.Score-want.Score) <= scoreTolerance*want.Score
		})
		if !same {
			t.Errorf("%q:\n got %+v\nwant %+v", question.Question, got, question.Matches)
		}
	}
}

func TestWordsAreCutAndStemmed(t *testing.T) {
	for text, want := range map[string][]string{
		// A joined name is found by its parts and as one word.
		"listOpenIssues":  {"listopenissu", "list", "open", "issu"},
		"GitHub":          {"github", "git", "hub"},
		"HTTPServer":      {"httpserver", "http", "server"},
		"apps/{slug}/log": {"app", "slug", "log"},
		"sign_in-pages":   {"sign", "page"},
		// Words with digits keep their ending, as in PostgreSQL.
		"oauth2 ids3s": {"oauth2", "ids3s"},
		// PostgreSQL keeps both letters of a word of three.
		"adding added odds erred": {"add", "add", "odd", "err"},
		"the company's own":       {"compani"},
		"Überprüfung":             {"überprüfung"},
	} {
		if got := words(text); !slices.Equal(got, want) {
			t.Errorf("%q = %q, want %q", text, got, want)
		}
	}
}

func TestMatchTellsHowMuchOfTheQuestionItHolds(t *testing.T) {
	index := New([]Document{
		{ID: "all", Own: Text{Strong: "renew a loan"}},
		{ID: "half", Own: Text{Strong: "loan"}, Summary: Text{Strong: "book"}},
		{ID: "none", Own: Text{Strong: "fine"}},
	})
	got := index.Rank("renew loan")
	if len(got) != 2 || got[0].ID != "all" || got[0].Share != 1 || got[1].Share <= 0 || got[1].Share >= 1 {
		t.Fatalf("matches = %+v", got)
	}
	if found := index.Rank("the of and"); len(found) != 0 {
		t.Fatalf("a question of stop words found %+v", found)
	}
	if found := New(nil).Rank("loan"); len(found) != 0 {
		t.Fatalf("an empty index found %+v", found)
	}
}
