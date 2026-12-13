package cli

import (
	"context"
	"fmt"

	"github.com/BenedettoLabs/driftkey/internal/config"
	"github.com/BenedettoLabs/driftkey/internal/store"
)

// openStore opens the database named by the config.
func openStore(ctx context.Context, cfg *config.Config) (*store.Store, error) {
	st, err := store.Open(ctx, config.ExpandHome(cfg.Store.Path), cfg.Store.Retention)
	if err != nil {
		return nil, fmt.Errorf("open database %s: %w", cfg.Store.Path, err)
	}
	return st, nil
}
