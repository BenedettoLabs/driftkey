package ui

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"

	"github.com/BenedettoLabs/driftkey/internal/export"
	"github.com/BenedettoLabs/driftkey/internal/scan"
)

// download is a temporary file to send instead of JSON. It is removed once
// sent.
type download struct {
	file *os.File
	name string
	kind string // the content type
}

func (d download) send(w http.ResponseWriter) {
	defer os.Remove(d.file.Name())
	defer d.file.Close()
	h := w.Header()
	h.Set("Content-Type", d.kind)
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Content-Disposition", `attachment; filename="`+d.name+`"`)
	h.Set("Cache-Control", "no-store")
	if info, err := d.file.Stat(); err == nil {
		h.Set("Content-Length", strconv.FormatInt(info.Size(), 10))
	}
	w.WriteHeader(http.StatusOK)
	_, _ = io.Copy(w, d.file)
}

// handleExport builds the zip of an open incident (by id), a closed one
// (by record number) or one host's case (by target).
func (s *Server) handleExport(full bool) func(*http.Request) (int, any) {
	return s.caseFile("application/zip", func(ctx context.Context, w io.Writer, c export.Case) (string, error) {
		_, err := export.Write(ctx, s.opts.Store, w, c, export.Options{Version: s.opts.Version, Full: full})
		return c.Filename(full), err
	})
}

// handleHTML builds the HTML report of the same cases, secrets masked.
func (s *Server) handleHTML() func(*http.Request) (int, any) {
	return s.caseFile("text/html; charset=utf-8", func(ctx context.Context, w io.Writer, c export.Case) (string, error) {
		b, err := export.HTML(ctx, s.opts.Store, c, export.Options{Version: s.opts.Version})
		if err == nil {
			_, err = w.Write(b)
		}
		return c.HTMLFilename(false), err
	})
}

// caseFile finds the case a request names and sends what write makes of it
// as a file to save.
func (s *Server) caseFile(kind string, write func(context.Context, io.Writer, export.Case) (string, error)) func(*http.Request) (int, any) {
	return func(r *http.Request) (int, any) {
		if s.opts.Store == nil {
			return http.StatusServiceUnavailable, apiError("the store is disabled")
		}
		c, err := s.exportCase(r.Context(), r)
		if errors.Is(err, scan.ErrNoHostCase) {
			return http.StatusNotFound, apiError(err.Error())
		}
		if errors.Is(err, scan.ErrNoIncident) {
			return http.StatusNotFound, apiError("that incident has changed since the page loaded; reload it")
		}
		if err != nil {
			return storeError(err)
		}
		// CreateTemp makes the file readable by this user only.
		f, err := os.CreateTemp("", "driftkey-case-*")
		if err != nil {
			return storeError(err)
		}
		name, err := write(r.Context(), f, c)
		if err == nil {
			_, err = f.Seek(0, io.SeekStart)
		}
		if err != nil {
			f.Close()
			os.Remove(f.Name())
			return storeError(err)
		}
		return http.StatusOK, download{file: f, name: name, kind: kind}
	}
}

func (s *Server) exportCase(ctx context.Context, r *http.Request) (export.Case, error) {
	if v := r.PathValue("n"); v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil {
			return export.Case{}, scan.ErrNoIncident
		}
		return export.FindClosed(ctx, s.opts.Store, n)
	}
	if t := r.PathValue("target"); t != "" {
		if err := validTarget(t); err != nil {
			return export.Case{}, fmt.Errorf("%w: %v", scan.ErrNoHostCase, err)
		}
		return export.FindHost(ctx, s.opts.Store, t)
	}
	id := r.PathValue("id")
	inc, err := scan.FindIncident(ctx, s.opts.Store, id)
	if err == nil && inc.ID != id {
		err = scan.ErrNoIncident
	}
	return export.Case{Open: &inc}, err
}
