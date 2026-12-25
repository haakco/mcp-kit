// Package wordrank finds short texts by the words of a question, in memory.
//
// It is meant for a few thousand entries that each have a name, a line of description and, ideally, a written summary:
// API operations, tools, guides. An entry has up to two texts, its own words and its summary. Each is scored alone,
// with its own word rarity, and the score of the entry is their average. An entry without a summary is scored on its
// own words only.
//
// The recipe is shared with an implementation in PostgreSQL. testdata/recipe.json holds its cases and is run by both
// sides, so a change of the formula, the weights, the stop words or the word endings has to be made on both.
package wordrank

import (
	"cmp"
	"math"
	"slices"
	"strings"
)

// Weights of the three parts of a text, and what a short text gains over a long one.
const (
	strongWeight = 1.0
	normalWeight = 0.7
	weakWeight   = 0.3
	shortGain    = 3.0
)

// sumOfSquares is 1/1² + 1/2² + 1/3² and so on, which bounds the rank of a repeated word, as in PostgreSQL's ts_rank.
const sumOfSquares = 1.64493406685

// Text is one text of an entry, split by how much its words count.
type Text struct {
	// Strong holds names: what the entry is called, and other words people use for it.
	Strong string `json:"strong"`
	// Normal holds one line of description, a path, tags.
	Normal string `json:"normal"`
	// Weak holds the long rest, such as field names.
	Weak string `json:"weak"`
}

func (text Text) isEmpty() bool { return text == Text{} }

// Document is one entry to find.
type Document struct {
	ID string `json:"id"`
	// Own holds the entry's own words.
	Own Text `json:"own"`
	// Summary says what the entry is for, in the words of people who look for it. It may be empty.
	Summary Text `json:"summary"`
}

// Match is one entry that holds at least one word of the question.
type Match struct {
	ID string
	// Score orders the matches of one question. Scores of two questions cannot be compared.
	Score float64
	// Share is how much of the question the entry holds, from 0 to 1. Rare words count more than common ones, and a word
	// that no entry holds counts most. A low share of the best match means that the question was not understood.
	Share float64
}

// posting is the rank of one word in one document.
type posting struct {
	document int
	rank     float64
}

// corpus holds one of the two texts of every document.
type corpus map[string][]posting

// Index is a set of documents, ready to be searched. It does not change, so callers may share it.
type Index struct {
	ids         []string
	hasSummary  []bool
	own         corpus
	summaries   corpus
	documentsIn float64
}

// New indexes the documents. Matches with the same score keep the order given here.
func New(documents []Document) *Index {
	index := &Index{own: corpus{}, summaries: corpus{}, documentsIn: float64(len(documents))}
	for i, document := range documents {
		index.ids = append(index.ids, document.ID)
		index.hasSummary = append(index.hasSummary, !document.Summary.isEmpty())
		index.own.add(i, document.Own)
		index.summaries.add(i, document.Summary)
	}
	return index
}

func (c corpus) add(document int, text Text) {
	weights := map[string][]float32{}
	length := 0
	for _, part := range []struct {
		text   string
		weight float32
	}{{text.Strong, strongWeight}, {text.Normal, normalWeight}, {text.Weak, weakWeight}} {
		for _, lexeme := range words(part.text) {
			weights[lexeme] = append(weights[lexeme], part.weight)
			length++
		}
	}
	scale := 1 + shortGain/math.Log2(1+float64(length))
	for lexeme, found := range weights {
		rank := float32(float64(rankOf(found)) * scale)
		c[lexeme] = append(c[lexeme], posting{document: document, rank: float64(rank)})
	}
}

// rankOf is PostgreSQL's ts_rank for a query of one word. weights has one entry for each time the word occurs.
func rankOf(weights []float32) float32 {
	var sum float32
	best, bestAt := float32(-1), 0
	for i, weight := range weights {
		sum += weight / float32((i+1)*(i+1))
		if weight > best {
			best, bestAt = weight, i
		}
	}
	return float32(float64(best+sum-best/float32((bestAt+1)*(bestAt+1))) / sumOfSquares)
}

// rarity is high for a word that few documents hold.
func (index *Index) rarity(c corpus, lexeme string) float64 {
	holders := float64(len(c[lexeme]))
	return math.Log(1 + (index.documentsIn-holders+0.5)/(holders+0.5))
}

// tally adds up what one document holds of the question.
type tally struct{ weight, rarity float64 }

// Rank returns every document that holds a word of the question, best first. Put other names for the wanted thing
// into the question too: they count as much as its own words.
func (index *Index) Rank(question string) []Match {
	asked := distinctLexemes(question)
	own, ownScale := index.score(index.own, asked)
	summaries, summaryScale := index.score(index.summaries, asked)
	matches := []Match{}
	for i, id := range index.ids {
		ownTally, isInOwn := own[i]
		summaryTally, isInSummary := summaries[i]
		if !isInOwn && !isInSummary {
			continue
		}
		score := ownTally.weight * ownTally.rarity / ownScale
		if index.hasSummary[i] {
			score = (score + summaryTally.weight*summaryTally.rarity/summaryScale) / 2
		}
		share := max(ownTally.rarity/ownScale, summaryTally.rarity/summaryScale)
		matches = append(matches, Match{ID: id, Score: score, Share: share})
	}
	slices.SortStableFunc(matches, func(a, b Match) int { return cmp.Compare(b.Score, a.Score) })
	return matches
}

// score tallies each document that holds an asked word, and the rarity of the whole question.
func (index *Index) score(c corpus, asked []string) (found map[int]tally, askedRarity float64) {
	found = map[int]tally{}
	for _, lexeme := range asked {
		rarity := index.rarity(c, lexeme)
		askedRarity += rarity
		for _, hit := range c[lexeme] {
			sum := found[hit.document]
			found[hit.document] = tally{weight: sum.weight + rarity*hit.rank, rarity: sum.rarity + rarity}
		}
	}
	return found, askedRarity
}

func distinctLexemes(question string) []string {
	lexemes := words(question)
	slices.Sort(lexemes)
	return slices.Compact(lexemes)
}

var stopWords = func() map[string]bool {
	set := map[string]bool{}
	for word := range strings.FieldsSeq(postgresStopWords) {
		set[word] = true
	}
	return set
}()

// postgresStopWords is PostgreSQL's english.stop, without the words that hold an apostrophe: words cuts those.
const postgresStopWords = `i me my myself we our ours ourselves you your yours yourself yourselves he him his himself she
her hers herself it its itself they them their theirs themselves what which who whom this that these those am is are was
were be been being have has had having do does did doing a an the and but if or because as until while of at by for with
about against between into through during before after above below to from up down in out on off over under again further
then once here there when where why how all any both each few more most other some such no nor not only own same so than
too very s t can will just don should now`
