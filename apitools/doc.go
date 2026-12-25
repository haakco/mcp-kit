// Package apitools offers a whole HTTP API to a model through four small tools instead of one tool per operation:
//
//   - whoami tells the caller who they are and what to do first.
//   - api_search finds operations and guides, and describes one in full.
//   - api_read calls an operation that changes nothing.
//   - api_write shows a change (dry-run) or makes it (confirm).
//
// The consumer supplies a Catalogue of its operations, its guides and a Host. The kit checks arguments against the
// contract, builds the request, keeps secrets out of both directions, cuts long answers and explains refusals. The
// Host decides who may see and do what, sends the request, and records approvals. The kit has no operation, permission
// or address of its own.
//
// Everything is closed by default: a field that the contract does not declare is not sent and not shown, a field whose
// name looks secret must be decided in the catalogue, and an operation that asks is refused unless the Host approves
// that very call.
package apitools
