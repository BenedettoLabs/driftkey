package cli

import (
	"context"
	"fmt"
	"time"

	"github.com/BenedettoLabs/driftkey/internal/config"
	"github.com/BenedettoLabs/driftkey/internal/scan"
	"github.com/BenedettoLabs/driftkey/internal/store"
)

// openStore opens the database named by the config and applies the settings
// kept in it to cfg.
func openStore(ctx context.Context, cfg *config.Config) (*store.Store, error) {
	file := *cfg
	st, err := openStoreKeeping(ctx, &file)
	if err != nil {
		return nil, err
	}
	*cfg = *scan.Effective(ctx, st, cfg)
	return st, nil
}

// openStoreKeeping opens the database and leaves cfg as the file has it, for
// the dashboard, which applies settings as they change.
func openStoreKeeping(ctx context.Context, cfg *config.Config) (*store.Store, error) {
	// Old data is deleted only after reading how long the person wants to
	// keep it, so the file's shorter default cannot override that.
	st, err := store.Open(ctx, config.ExpandHome(cfg.Store.Path), "")
	if err != nil {
		return nil, fmt.Errorf("open database %s: %w", cfg.Store.Path, err)
	}
	keep, err := store.ParseRetention(scan.Effective(ctx, st, cfg).Store.Retention)
	if err == nil && keep > 0 {
		_, err = st.PruneFacts(ctx, time.Now().Add(-keep))
	}
	if err != nil {
		st.Close()
		return nil, err
	}
	return st, nil
}
