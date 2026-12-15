package scan

import (
	"context"
	"errors"

	"github.com/BenedettoLabs/driftkey/internal/store"
)

// How the person wants AI in Driftkey: the model set up in the config, their
// own assistant over MCP, or both.
const (
	AIBuiltin = "builtin"
	AIOwn     = "own"
	AIBoth    = "both"
)

const aiModeSetting = "ai_mode"

// AIMode is the saved choice. Without one it is the built-in AI when a model
// is configured, and the person's own assistant otherwise.
func AIMode(ctx context.Context, st *store.Store, configured bool) (string, error) {
	v, err := st.Setting(ctx, aiModeSetting)
	if err != nil {
		return "", err
	}
	switch v {
	case AIBuiltin, AIOwn, AIBoth:
		return v, nil
	}
	if configured {
		return AIBuiltin, nil
	}
	return AIOwn, nil
}

// SetAIMode saves the choice.
func SetAIMode(ctx context.Context, st *store.Store, mode string) error {
	switch mode {
	case AIBuiltin, AIOwn, AIBoth:
		return st.SetSetting(ctx, aiModeSetting, mode)
	}
	return errors.New("choose builtin, own or both")
}

// ModelAllowed reports whether Driftkey may call its configured model on its
// own. It may not once the person chose their own assistant, or when the
// choice cannot be read.
func ModelAllowed(ctx context.Context, st *store.Store) bool {
	if st == nil {
		return true
	}
	mode, err := AIMode(ctx, st, true)
	return err == nil && mode != AIOwn
}
