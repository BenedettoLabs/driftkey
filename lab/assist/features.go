package main

import (
	"context"
	"errors"
	"time"

	"github.com/BenedettoLabs/driftkey/internal/scan"
	"github.com/BenedettoLabs/driftkey/internal/store"
)

func (o *outcome) hunt(ctx context.Context, st *store.Store, p *recorder, c huntCase) error {
	h, err := scan.RunHunt(ctx, st, p, scan.HuntRequest{Report: c.report, Redact: true})
	if err != nil {
		return err
	}
	o.Text, o.Error, o.Facts, o.Warnings, o.Added, o.Behaviours = h.Text, h.AIError, h.Headline, h.Warnings, h.Added, h.Behaviours
	for _, m := range h.Sweep.Indicators {
		if len(m.Hosts) > 0 {
			o.Indicators = append(o.Indicators, m.Value)
		}
	}
	return nil
}

func (o *outcome) briefing(ctx context.Context, dir string, p *recorder, c briefCase) error {
	st, err := openStore(dir, "briefing-"+c.name)
	if err != nil {
		return err
	}
	defer st.Close()
	if err := c.fill(ctx, st, time.Now()); err != nil {
		return err
	}
	b, err := scan.BuildBriefing(ctx, st, 0)
	if err != nil {
		return err
	}
	o.Facts = b.Headline
	for _, x := range b.Items {
		o.Facts += "\n" + x.ID + " " + x.Severity + " " + x.Title + " | " + x.What
		for _, h := range x.Hosts {
			o.Facts += " " + h
		}
	}
	if err := scan.SummarizeBriefing(ctx, st, p, b, true); err != nil {
		if !errors.Is(err, scan.ErrNothingNew) {
			o.Error = err.Error()
		}
		return nil
	}
	o.Text = b.Text
	if b.Warning != "" {
		o.Warnings = []string{b.Warning}
	}
	return nil
}

func (o *outcome) ask(ctx context.Context, st *store.Store, p *recorder, incident string, c askCase) error {
	k, err := scan.LoadCase(ctx, st, incident, c.host, c.question)
	if err != nil {
		return err
	}
	o.Facts = c.question
	// Answers are not recorded, so no case sees an earlier one.
	a, err := k.Ask(ctx, st, p, true)
	if err != nil {
		o.Error = err.Error()
		return nil
	}
	o.Text = a.Text
	if a.Warning != "" {
		o.Warnings = []string{a.Warning}
	}
	for _, r := range a.Sources {
		o.Sources = append(o.Sources, r.ID+" "+r.Text+" "+r.Detail)
	}
	for _, x := range a.Checks {
		o.Checks = append(o.Checks, x.Check+" "+x.Host+" "+x.Arg)
	}
	return nil
}
