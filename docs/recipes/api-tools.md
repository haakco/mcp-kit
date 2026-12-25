# A whole API behind four tools

One MCP tool for each API operation is simple until there are hundreds. A client then loads the whole list before the
first question, and the model has to pick from it. `apitools` offers four tools instead, whatever the size of the API:

| Tool | Use |
|---|---|
| `whoami` | Who is calling, their access, what to do first |
| `api_search` | Find an operation or a guide by everyday words, or see one in full |
| `api_read` | Call an operation that changes nothing |
| `api_write` | Show a change (`dry-run`) or make it (`confirm`) |

Keep a few task tools of your own beside them for what people do every day. Below about thirty operations, one tool for
each is still the better choice.

## Who owns what

The kit checks arguments against the contract, builds the request, refuses secrets in arguments, hides them in answers,
cuts long answers and explains refusals. You own the operations, the permissions, the transport, the storage of
approvals, the audit log and the words of your guides.

## 1. Generate a catalogue

Generate the catalogue from your API contract, and commit it. `apitools.Load` reads it at start and names every problem.
Call it in a test too, so that a problem fails there and not at start.

```json
{
  "schemas": {"Order": {"type": "object", "properties": {"id": {"type": "string"}, "webhookSecret": {"type": "string"}}}},
  "operations": [{
    "id": "orders-list", "service": "shop", "method": "GET", "path": "/shops/{shop}/orders",
    "summary": "List the orders of a shop", "area": "orders", "effect": "read", "permission": "orders.read",
    "purpose": "Shows what customers bought", "otherNames": ["sales"], "whenToUse": "Someone asks what was sold",
    "parameters": [
      {"name": "shop", "in": "path", "required": true, "schema": {"type": "string"}},
      {"name": "ids", "in": "query", "joined": true, "schema": {"type": "array", "items": {"type": "string"}}}
    ],
    "presets": [{"field": "path.shop", "from": "shop"}],
    "answer": {
      "contentTypes": ["application/json"], "omit": ["*.webhookSecret"],
      "schema": {"type": "object", "properties": {
        "orders": {"type": "array", "items": {"$ref": "#/schemas/Order"}}, "nextCursor": {"type": "string"}
      }}
    }
  }]
}
```

Schemas are JSON Schema 2020-12, which OpenAPI 3.1 uses. Point `$ref` at `#/schemas/<name>`.

How a field is written:

| Written | Means |
|---|---|
| `path.shop`, `query.limit`, `header.x-region` | A parameter. Header names are in lower case |
| `body.lines[].item` | A field of the request body, here in each member of a list |
| `orders[].customer.name` | A field of the answer |
| `body.items.*.shop` | A field under a free key |
| `*.webhookSecret` | Every field with that name |

In a schema that contains itself, write a field once, by its outermost path. It then means every level.

What a contract does not say, and your generator has to add:

| Field | Decision |
| --- | --- |
| `effect` | `read` or `write`. A search that uses `POST` is a read |
| `ask` | Why a person must approve each call, such as `money` |
| `rules` | The same for some arguments only, such as `{"field": "query.allShops", "values": ["true"], "ask": "every shop"}`. Without `values` it applies whenever the field is there, also when it is empty |
| `presets` | Fields the caller does not choose: `from` a value of `Access.Fill`, or a fixed `value`. Another value is refused, unless the caller has the grant in `openTo` |
| `inputOmit`, `inputShow` | Fields that hold a secret, and fields that only look like it |
| `answer.omit`, `answer.show` | The same for answers |
| `elsewhere` | Where a person does what these tools cannot, such as making a key |
| `purpose`, `otherNames`, `whenToUse` | The summary that search relies on. Write it in the words of your users |

A field whose name looks secret (`apitools.SecretName`) and that has no decision fails the load. The names count when they
are joined or numbered too, such as `PGPASSWORD` and `apiKey2`. A field that the contract does not declare is never sent and never
shown. The answer only counts such fields, so a high `undeclaredFields` means that the contract is behind. A free key that
differs from a declared field in capital letters only is refused, because many APIs would read it as that field.

`answer.contentTypes` is required. An answer of any other type is not shown, because what is hidden depends on the type. If
your API sends JSON without a `Content-Type` header, fix that first: Go then calls it `text/plain`.

The list that a long answer is cut in, and the field with the next page, are found by themselves when there is one list
at the top and a usual name such as `nextCursor`. Otherwise set `answer.rows` (`"page.items[]"`) and `answer.cursor`.

## 2. Write a Host

```go
type Host interface {
    Access(ctx context.Context) (apitools.Access, error)
    Send(ctx context.Context, call *apitools.Call) (*apitools.Reply, error)
    Approve(ctx context.Context, call *apitools.Call) (apitools.Decision, error)
}
```

- **`Access`** names the caller. `Sees` decides which operations exist for them. Without it nothing is found.
  `Fill` holds the values for presets, such as the shop they act in. `Grants` names the presets that they may give another
  value, such as a branch of that shop. Your API has to check that value. `Check` applies rules of your own to a request before
  it is shown, approved or sent, such as "only inside this shop".
- **`Send`** calls the API that `call.Operation.Service` names, with the caller's own credentials. It never follows a redirect to
  another host, never repeats a change and stops reading at `MaxReplyBytes`. Your API still checks every permission.
- **`Approve`** is asked before each call with an `Ask`. The zero `Decision` refuses, and so does an error.
- An error that is an `*apitools.Refusal` is shown. Any other is logged, and the caller only learns that it failed.
  Translate your API's own error format into `Reply.Refusal`. Without it only the status and the request ID are shown.

### Approvals

`Approve` is called when the arguments are known to be right, just before the request is sent.

1. Look for an approval of this caller with `call.Fingerprint`. If there is one, mark it as used in the same statement
   that finds it (`UPDATE ... RETURNING`) and return `Approved`.
2. Otherwise save the request and return `Waiting` with the `URL` of a page where a person decides.

The assistant shows the link and sends the same call again. Any other argument has another fingerprint and needs a new
approval. If the account that a call acts in is not in the request, add it to the fingerprint yourself.

Let people decide on a page that an assistant cannot use, show them the request that you saved, and look up the names
behind IDs on the server. An answer in the chat is not an approval.

## 3. Register the tools

```go
tools, err := apitools.New(&apitools.Config{Catalogue: catalogue, Host: host, Guides: guides})
if err != nil {
    return err
}
for _, tool := range tools {
    server.AddTool(tool.Definition, tool.Handle)
}
```

Call `New` once for each process: it holds the search index and the count of open calls. With a server for each kind of
caller, register the same tools in each. You may change titles and descriptions before you register them.

An answer is one JSON text. A refusal is the same with `isError` set:

```json
{"category": "approval_needed", "message": "Nothing was sent. A person must approve this first.",
 "approveAt": "https://shop.example/approvals/7", "expiresAt": "2026-01-02T03:04:05Z", "next": "Show the person this link and wait. ..."}
```

## Limits

| Limit | Value |
|---|---|
| Part of an answer in `api_read` | 32 KiB, up to 128 KiB with `maxBytes` |
| Answer of a change | Not cut, 2 MiB at most |
| Request | 256 KiB, or `body.maxBytes` |
| Open requests of one caller in one process | 4 |

A list is cut between rows. `more.position` holds the number of rows shown and a hash of the last one. The next call
reads the same page of the API again. If that row has changed the answer is `start_again`. A row that is larger than the
whole limit is named in `skippedRows`. The API's own cursor appears after the last row only, so no row is missed.

## Moving from one tool for each operation

1. Record the request that each old tool sends, with every argument filled in.
2. Build the catalogue. Put the old tool names into `names`, so that search still finds them.
3. Replay the recorded arguments through `api_read` and `api_write` with a `Host` that remembers its calls. Compare
   method, path, query, headers and body.
4. Write the summaries. Then have someone else write everyday questions, and measure how often the right operation is
   among the first five. Do not tune on those questions.
5. Delete the old tools and the recording in the same release. Tell users that tool names changed: allow lists in their
   clients name the old ones.
