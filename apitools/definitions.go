package apitools

import (
	"encoding/json"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const callProperties = `
    "operation": {"type": "string", "description": "The operation, as api_search names it."},
    "path": {"type": "object", "description": "Path parameters by name."},
    "query": {"type": "object", "description": "Query parameters by name."},
    "headers": {"type": "object", "description": "Only headers that the operation declares."},
    "body": {"type": ["object", "array"], "description": "The JSON body, not as text."}`

func definition(name, title, description, schema string, isReadOnly bool) *mcp.Tool {
	return &mcp.Tool{
		Name: name, Title: title, Description: description, InputSchema: json.RawMessage(schema),
		Annotations: &mcp.ToolAnnotations{
			Title: title, ReadOnlyHint: isReadOnly, IdempotentHint: isReadOnly, DestructiveHint: new(!isReadOnly), OpenWorldHint: new(false),
		},
	}
}

func whoAmIDefinition() *mcp.Tool {
	return definition(ToolWhoAmI, "Who am I", "Shows your account, your access and what to do first.",
		`{"type": "object", "properties": {}, "additionalProperties": false}`, true)
}

func searchDefinition() *mcp.Tool {
	return definition(ToolSearch, "Find an operation",
		"Finds API operations and guides. Say what you want to do in query and put other names for it in otherNames. "+
			"Or give one operation, schema or guide to see it in full.",
		`{"type": "object", "additionalProperties": false, "properties": {
    "query": {"type": "string", "description": "What you want to do, in everyday words."},
    "otherNames": {"type": "array", "items": {"type": "string"}, "description": "Other names for the thing or the action."},
    "limit": {"type": "integer", "minimum": 1, "maximum": 20, "default": 5},
    "operation": {"type": "string", "description": "Show this operation in full."},
    "schema": {"type": "string", "description": "Show this schema, which an operation refers to."},
    "guide": {"type": "string", "description": "Show this guide."}
}}`, true)
}

func readDefinition() *mcp.Tool {
	return definition(ToolRead, "Read from the API",
		"Calls one operation that changes nothing. A long list comes in parts: send the same call with the position from more.",
		`{"type": "object", "additionalProperties": false, "required": ["operation"], "properties": {`+callProperties+`,
    "fields": {"type": "array", "items": {"type": "string"}, "description": "Show only these fields, such as id or owner.name."},
    "maxBytes": {"type": "integer", "minimum": 1024, "maximum": 131072, "default": 32768},
    "position": {"type": "string", "description": "Where the last part ended."}
}}`, true)
}

func writeDefinition() *mcp.Tool {
	return definition(ToolWrite, "Change through the API",
		"Calls one operation that changes something. Use mode dry-run to see the request, then confirm with the same arguments. "+
			"If a person must approve, show them the link, wait, and send the same call again.",
		`{"type": "object", "additionalProperties": false, "required": ["operation", "mode"], "properties": {
    "mode": {"type": "string", "enum": ["dry-run", "confirm"], "description": "dry-run sends nothing. confirm makes the change."},`+
			callProperties+`,
    "text": {"type": "string", "description": "A body that is not JSON, or a file, as text."},
    "base64": {"type": "string", "description": "The same body or file, encoded as base64. Give this or text."},
    "contentType": {"type": "string", "description": "The type of text or base64."}
}}`, false)
}
