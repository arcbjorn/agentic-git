package api

import (
	"context"

	"github.com/arcbjorn/agentic-git/internal/authz"
)

// withIdentity attaches the authenticated identity to a request context.
func withIdentity(ctx context.Context, id *authz.Identity) context.Context {
	return context.WithValue(ctx, identityKey, id)
}

// identityFrom retrieves the authenticated identity.
//
// It returns nil when absent rather than panicking, and every caller treats nil
// as "no access". A missing identity is then a denial, not a crash or an
// accidental grant.
func identityFrom(ctx context.Context) *authz.Identity {
	id, _ := ctx.Value(identityKey).(*authz.Identity)
	return id
}
