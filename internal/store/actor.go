package store

import "context"

// The person acting is carried in the context, so that decisions can record
// who made them without every call naming one.

type actorKey struct{}

const maxActor = 100

// WithActor names the person acting under ctx.
func WithActor(ctx context.Context, name string) context.Context {
	if len(name) > maxActor {
		name = name[:maxActor]
	}
	return context.WithValue(ctx, actorKey{}, name)
}

// Actor is the person named by WithActor, or "" for Driftkey itself, such as
// a scheduled scan.
func Actor(ctx context.Context) string {
	name, _ := ctx.Value(actorKey{}).(string)
	return name
}
