package apitools

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/haakco/mcp-kit/wordrank"
)

const (
	defaultHits = 5
	maxHits     = 20
	maxGuides   = 2
	// weakShare is how much of the question the best match has to hold. Below it the areas are listed too.
	weakShare = 0.5
	// maxListedFields bounds the optional fields that a hit names.
	maxListedFields = 25
	// maxDetailBytes bounds the shared schemas that come with one operation.
	maxDetailBytes = 24 << 10
)

// Guide is a page of help that no single operation gives.
type Guide struct {
	Name  string
	Title string
	// About is one line that says when to read it.
	About string
	// Text is Markdown.
	Text string
}

// finder holds the search index over a catalogue and its guides.
type finder struct {
	catalogue  *Catalogue
	operations *wordrank.Index
	guides     *wordrank.Index
	guideOf    map[string]Guide
}

func newFinder(catalogue *Catalogue, guides []Guide) (*finder, error) {
	find := &finder{catalogue: catalogue, guideOf: map[string]Guide{}}
	pages := []wordrank.Document{}
	for _, guide := range guides {
		if _, isTwice := find.guideOf[guide.Name]; isTwice || guide.Name == "" || guide.Text == "" {
			return nil, fmt.Errorf("apitools: guide %q needs a name of its own and a text", guide.Name)
		}
		find.guideOf[guide.Name] = guide
		own := wordrank.Text{Strong: guide.Name + " " + guide.Title, Normal: guide.About, Weak: guide.Text}
		pages = append(pages, wordrank.Document{ID: guide.Name, Own: own})
	}
	entries := []wordrank.Document{}
	for _, known := range catalogue.entries {
		entries = append(entries, known.document())
	}
	find.guides, find.operations = wordrank.New(pages), wordrank.New(entries)
	return find, nil
}

func (e *entry) document() wordrank.Document {
	required, optional := e.fieldNames(&Access{})
	return wordrank.Document{
		ID: e.ID,
		Own: wordrank.Text{
			Strong: joinWords(e.ID, e.Names...),
			Normal: joinWords(e.Summary+" "+e.Path, append(slices.Clone(e.Tags), e.Area)...),
			Weak:   joinWords(e.Description, slices.Concat(required, optional)...),
		},
		Summary: wordrank.Text{Strong: joinWords(e.Purpose, e.OtherNames...), Normal: e.WhenToUse},
	}
}

func joinWords(first string, rest ...string) string {
	return strings.TrimSpace(first + " " + strings.Join(rest, " "))
}

// fieldNames lists what a caller gives: parameters and the first level of the body, without secrets and without presets
// that this caller cannot change.
func (e *entry) fieldNames(access *Access) (required, optional []string) {
	add := func(field string, isRequired bool) {
		preset := slices.IndexFunc(e.Presets, func(preset Preset) bool { return preset.Field == field })
		isPreset := preset >= 0
		switch {
		case isMarked(e.InputOmit, field) || (isPreset && !access.opens(&e.Presets[preset])):
		case isPreset:
			optional = append(optional, field)
		case isRequired:
			required = append(required, field)
		default:
			optional = append(optional, field)
		}
	}
	for i := range e.Parameters {
		add(e.Parameters[i].field(), e.Parameters[i].Required)
	}
	for _, field := range slices.Sorted(maps.Keys(e.input.fields)) {
		name, isBody := strings.CutPrefix(field, "body.")
		if isBody && !strings.ContainsAny(name, ".[") {
			add(field, e.requiredInBody[name])
		}
	}
	return required, optional
}

type searchArguments struct {
	Query      string   `json:"query"`
	OtherNames []string `json:"otherNames"`
	Limit      int      `json:"limit"`
	Operation  string   `json:"operation"`
	Schema     string   `json:"schema"`
	Guide      string   `json:"guide"`
}

// hit is one found operation, short enough to list twenty of them.
type hit struct {
	Operation  string   `json:"operation"`
	Summary    string   `json:"summary"`
	Tool       string   `json:"tool,omitempty"`
	Ask        string   `json:"asksAPersonBecause,omitempty"`
	Permission string   `json:"permission,omitempty"`
	Allowed    Allowed  `json:"allowed"`
	Required   []string `json:"required,omitempty"`
	Optional   []string `json:"optional,omitempty"`
	Elsewhere  string   `json:"elsewhere,omitempty"`
}

type guideHit struct {
	Guide string `json:"guide"`
	About string `json:"about"`
}

type found struct {
	Operations []hit      `json:"operations"`
	Guides     []guideHit `json:"guides,omitempty"`
	// Areas counts the operations of each area, when the question found little.
	Areas map[string]int `json:"areas,omitempty"`
	Next  string         `json:"next"`
}

func (t *toolset) find(_ context.Context, access *Access, raw json.RawMessage) (any, error) {
	given := &searchArguments{Limit: defaultHits}
	if refusal := decodeArguments(raw, given); refusal != nil {
		return nil, refusal
	}
	asked := 0
	for _, choice := range []string{given.Query, given.Operation, given.Schema, given.Guide} {
		if strings.TrimSpace(choice) != "" {
			asked++
		}
	}
	switch {
	case asked != 1:
		return nil, invalid("query", "give exactly one of query, operation, schema and guide")
	case given.Limit < 1 || given.Limit > maxHits:
		return nil, invalid("limit", fmt.Sprintf("must be from 1 to %d", maxHits))
	case given.Operation != "":
		return t.search.describe(access, given.Operation)
	case given.Schema != "":
		return t.search.schema(access, given.Schema)
	case given.Guide != "":
		return t.search.guide(given.Guide)
	}
	return t.search.query(access, given), nil
}

func (f *finder) query(access *Access, given *searchArguments) *found {
	question := joinWords(given.Query, given.OtherNames...)
	answer := &found{Operations: []hit{}, Next: "Give operation to see one in full, or call it with the tool that it names."}
	bestShare := 0.0
	for _, match := range f.operations.Rank(question) {
		known := f.catalogue.byID[match.ID]
		if !access.sees(known.Operation) {
			continue
		}
		bestShare = max(bestShare, match.Share)
		if answer.Operations = append(answer.Operations, known.hit(access)); len(answer.Operations) == given.Limit {
			break
		}
	}
	for _, match := range f.guides.Rank(question) {
		if len(answer.Guides) < maxGuides && match.Share >= weakShare {
			answer.Guides = append(answer.Guides, guideHit{Guide: match.ID, About: f.guideOf[match.ID].About})
		}
	}
	if bestShare < weakShare {
		answer.Areas = f.areas(access)
		answer.Next = "Little matches. Try other names, or the name of an area."
	}
	return answer
}

func (f *finder) areas(access *Access) map[string]int {
	areas := map[string]int{}
	for _, known := range f.catalogue.entries {
		if known.Area != "" && access.sees(known.Operation) {
			areas[known.Area]++
		}
	}
	return areas
}

func (e *entry) hit(access *Access) hit {
	required, optional := e.fieldNames(access)
	if more := len(optional) - maxListedFields; more > 0 {
		optional = append(optional[:maxListedFields], fmt.Sprintf("and %d more", more))
	}
	short := hit{
		Operation: e.ID, Summary: e.Summary, Tool: e.tool(), Ask: e.Ask, Permission: e.Permission, Allowed: access.allows(e.Operation),
		Required: required, Optional: optional, Elsewhere: e.Elsewhere,
	}
	if e.Purpose != "" {
		short.Summary = e.Purpose
	}
	return short
}

// tool names the tool that calls the operation.
func (e *entry) tool() string {
	switch {
	case e.Elsewhere != "":
		return ""
	case e.Effect == EffectRead:
		return ToolRead
	}
	return ToolWrite
}

// detail is one operation in full.
type detail struct {
	hit
	Description string         `json:"description,omitempty"`
	WhenToUse   string         `json:"whenToUse,omitempty"`
	Method      string         `json:"method"`
	Path        string         `json:"path"`
	Parameters  []Parameter    `json:"parameters,omitempty"`
	Body        *Body          `json:"body,omitempty"`
	Answer      *Answer        `json:"answer,omitempty"`
	AsksWhen    []Rule         `json:"asksWhen,omitempty"`
	FilledIn    []string       `json:"filledInForYou,omitempty"`
	Refused     []string       `json:"secretsRefused,omitempty"`
	Schemas     map[string]any `json:"schemas,omitempty"`
	MoreSchemas []string       `json:"moreSchemas,omitempty"`
}

func (f *finder) describe(access *Access, id string) (any, error) {
	known := f.catalogue.byID[id]
	if known == nil || !access.sees(known.Operation) {
		return nil, refuse(CategoryNotFound, "There is no such operation. Search with query.")
	}
	full := &detail{
		hit: known.hit(access), Description: known.Description, WhenToUse: known.WhenToUse, Method: known.Method, Path: known.Path,
		Parameters: known.Parameters, Body: known.Body, Answer: known.Answer, AsksWhen: known.Rules, Refused: known.InputOmit,
		Schemas: map[string]any{},
	}
	for _, preset := range known.Presets {
		full.FilledIn = append(full.FilledIn, preset.Field)
	}
	size := 0
	for _, name := range known.schemaNames {
		if size += jsonSize(f.catalogue.schemas[name]); size > maxDetailBytes {
			full.MoreSchemas = append(full.MoreSchemas, name)
		} else {
			full.Schemas[name] = f.catalogue.schemas[name]
		}
	}
	return full, nil
}

type schemaAnswer struct {
	Name   string `json:"schema"`
	Schema any    `json:"definition"`
}

// schema shows a shared schema only if an operation that the caller may see uses it.
func (f *finder) schema(access *Access, name string) (any, error) {
	name = strings.TrimPrefix(name, schemaRefPrefix)
	for _, known := range f.catalogue.entries {
		if slices.Contains(known.schemaNames, name) && access.sees(known.Operation) {
			return &schemaAnswer{Name: name, Schema: f.catalogue.schemas[name]}, nil
		}
	}
	return nil, refuse(CategoryNotFound, "There is no such schema.")
}

type guideAnswer struct {
	Guide string `json:"guide"`
	Title string `json:"title"`
	Text  string `json:"text"`
}

func (f *finder) guide(name string) (any, error) {
	if page, has := f.guideOf[name]; has {
		return &guideAnswer{Guide: page.Name, Title: page.Title, Text: page.Text}, nil
	}
	refusal := refuse(CategoryNotFound, "There is no such guide.")
	refusal.Next = "The guides are " + strings.Join(slices.Sorted(maps.Keys(f.guideOf)), ", ") + "."
	return nil, refusal
}
