package storage

import (
	"context"
	"database/sql"
	"encoding/json"
	"strings"
	"time"

	"github.com/dirirahmed/Net-Pulse/internal/intel"
)

// The intel tables keep each record as JSON in data, plus the columns that
// queries filter and sort on.

// sqlBatch bounds the size of IN (...) lists.
const sqlBatch = 500

func (s *Store) inTx(ctx context.Context, fn func(*sql.Tx) error) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	if err := fn(tx); err != nil {
		tx.Rollback()
		return err
	}
	return tx.Commit()
}

func (s *Store) ReplaceKEV(ctx context.Context, entries []intel.KEV) error {
	return s.inTx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM intel_kev`); err != nil {
			return err
		}
		stmt, err := tx.PrepareContext(ctx, `INSERT OR REPLACE INTO intel_kev (cve, date_added, ransomware, search, data) VALUES (?, ?, ?, ?, ?)`)
		if err != nil {
			return err
		}
		defer stmt.Close()
		for _, k := range entries {
			data, _ := json.Marshal(k)
			search := strings.ToLower(strings.Join([]string{k.CVE, k.Vendor, k.Product, k.Name}, " "))
			if _, err := stmt.ExecContext(ctx, k.CVE, k.DateAdded.Unix(), boolInt(k.Ransomware), search, string(data)); err != nil {
				return err
			}
		}
		return nil
	})
}

func (s *Store) KEVMap(ctx context.Context) (map[string]intel.KEV, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT data FROM intel_kev`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]intel.KEV{}
	for rows.Next() {
		var k intel.KEV
		if err := scanJSON(rows, &k); err != nil {
			return nil, err
		}
		out[k.CVE] = k
	}
	return out, rows.Err()
}

func (s *Store) QueryKEV(ctx context.Context, q intel.KEVQuery) ([]intel.KEV, int, error) {
	where, args := []string{"date_added >= ?"}, []any{q.Since.Unix()}
	if t := strings.ToLower(strings.TrimSpace(q.Text)); t != "" {
		where, args = append(where, "search LIKE ? ESCAPE '\\'"), append(args, "%"+likeEscape(t)+"%")
	}
	if q.RansomwareOnly {
		where = append(where, "ransomware = 1")
	}
	cond := strings.Join(where, " AND ")
	var total int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM intel_kev WHERE `+cond, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	rows, err := s.db.QueryContext(ctx, `SELECT data FROM intel_kev WHERE `+cond+
		` ORDER BY date_added DESC, cve DESC LIMIT ? OFFSET ?`, append(args, limitOr(q.Limit), q.Offset)...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []intel.KEV{}
	for rows.Next() {
		var k intel.KEV
		if err := scanJSON(rows, &k); err != nil {
			return nil, 0, err
		}
		out = append(out, k)
	}
	return out, total, rows.Err()
}

func (s *Store) UpsertCVEs(ctx context.Context, cves []intel.CVE) error {
	return s.inTx(ctx, func(tx *sql.Tx) error {
		stmt, err := tx.PrepareContext(ctx, `INSERT OR REPLACE INTO intel_cves (id, published, severity, score, kev, search, data) VALUES (?, ?, ?, ?, ?, ?, ?)`)
		if err != nil {
			return err
		}
		defer stmt.Close()
		for _, c := range cves {
			data, _ := json.Marshal(c)
			search := strings.ToLower(c.ID + " " + c.Description + " " + strings.Join(c.CWEs, " "))
			var score any
			if c.Score != nil {
				score = *c.Score
			}
			if _, err := stmt.ExecContext(ctx, c.ID, c.Published.Unix(), c.Severity, score, boolInt(c.KEV), search, string(data)); err != nil {
				return err
			}
		}
		return nil
	})
}

func (s *Store) CVEsByID(ctx context.Context, ids []string) ([]intel.CVE, error) {
	out := []intel.CVE{}
	for start := 0; start < len(ids); start += sqlBatch {
		chunk := ids[start:min(start+sqlBatch, len(ids))]
		args := make([]any, len(chunk))
		for i, id := range chunk {
			args[i] = id
		}
		rows, err := s.db.QueryContext(ctx, `SELECT data FROM intel_cves WHERE id IN (?`+strings.Repeat(",?", len(chunk)-1)+`)`, args...)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var c intel.CVE
			if err := scanJSON(rows, &c); err != nil {
				rows.Close()
				return nil, err
			}
			out = append(out, c)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func (s *Store) QueryCVEs(ctx context.Context, q intel.CVEQuery) ([]intel.CVE, int, error) {
	where, args := []string{"published >= ?"}, []any{q.Since.Unix()}
	if len(q.Severity) > 0 {
		where = append(where, "severity IN (?"+strings.Repeat(",?", len(q.Severity)-1)+")")
		for _, sv := range q.Severity {
			args = append(args, sv)
		}
	}
	if t := strings.ToLower(strings.TrimSpace(q.Text)); t != "" {
		where, args = append(where, "search LIKE ? ESCAPE '\\'"), append(args, "%"+likeEscape(t)+"%")
	}
	if c := strings.ToLower(strings.TrimSpace(q.CWE)); c != "" {
		where, args = append(where, "search LIKE ? ESCAPE '\\'"), append(args, "%"+likeEscape(c)+"%")
	}
	if q.KEVOnly {
		where = append(where, "kev = 1")
	}
	cond := strings.Join(where, " AND ")
	var total int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM intel_cves WHERE `+cond, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	rows, err := s.db.QueryContext(ctx, `SELECT data FROM intel_cves WHERE `+cond+
		` ORDER BY published DESC, id DESC LIMIT ? OFFSET ?`, append(args, limitOr(q.Limit), q.Offset)...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []intel.CVE{}
	for rows.Next() {
		var c intel.CVE
		if err := scanJSON(rows, &c); err != nil {
			return nil, 0, err
		}
		out = append(out, c)
	}
	return out, total, rows.Err()
}

// PruneCVEs drops recent-feed CVEs older than the window, keeping any that a
// product lookup still refers to.
func (s *Store) PruneCVEs(ctx context.Context, publishedBefore time.Time) (int64, error) {
	res, err := s.db.ExecContext(ctx, `DELETE FROM intel_cves WHERE published < ?
		AND id NOT IN (SELECT cve FROM intel_product_cves)`, publishedBefore.Unix())
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

func (s *Store) SaveProductCVEs(ctx context.Context, cpe string, at time.Time, ids []string) error {
	return s.inTx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM intel_product_cves WHERE cpe = ?`, cpe); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT OR REPLACE INTO intel_products (cpe, fetched_at) VALUES (?, ?)`, cpe, at.Unix()); err != nil {
			return err
		}
		stmt, err := tx.PrepareContext(ctx, `INSERT OR IGNORE INTO intel_product_cves (cpe, cve) VALUES (?, ?)`)
		if err != nil {
			return err
		}
		defer stmt.Close()
		for _, id := range ids {
			if _, err := stmt.ExecContext(ctx, cpe, id); err != nil {
				return err
			}
		}
		return nil
	})
}

func (s *Store) ProductCVEs(ctx context.Context, cpe string) ([]string, time.Time, bool, error) {
	var at int64
	err := s.db.QueryRowContext(ctx, `SELECT fetched_at FROM intel_products WHERE cpe = ?`, cpe).Scan(&at)
	if err == sql.ErrNoRows {
		return nil, time.Time{}, false, nil
	}
	if err != nil {
		return nil, time.Time{}, false, err
	}
	rows, err := s.db.QueryContext(ctx, `SELECT cve FROM intel_product_cves WHERE cpe = ?`, cpe)
	if err != nil {
		return nil, time.Time{}, false, err
	}
	defer rows.Close()
	ids := []string{}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, time.Time{}, false, err
		}
		ids = append(ids, id)
	}
	return ids, time.Unix(at, 0).UTC(), true, rows.Err()
}

func (s *Store) ReplaceAdvisories(ctx context.Context, items []intel.Advisory) error {
	return s.inTx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM intel_advisories`); err != nil {
			return err
		}
		for _, a := range items {
			data, _ := json.Marshal(a)
			if _, err := tx.ExecContext(ctx, `INSERT OR REPLACE INTO intel_advisories (link, published, data) VALUES (?, ?, ?)`,
				a.Link, a.Published.Unix(), string(data)); err != nil {
				return err
			}
		}
		return nil
	})
}

func (s *Store) ListAdvisories(ctx context.Context, limit int) ([]intel.Advisory, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT data FROM intel_advisories ORDER BY published DESC LIMIT ?`, limitOr(limit))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []intel.Advisory{}
	for rows.Next() {
		var a intel.Advisory
		if err := scanJSON(rows, &a); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

func (s *Store) SaveSourceStatus(ctx context.Context, st intel.SourceStatus) error {
	data, _ := json.Marshal(st)
	_, err := s.db.ExecContext(ctx, `INSERT OR REPLACE INTO intel_sources (source, data) VALUES (?, ?)`, st.Source, string(data))
	return err
}

func (s *Store) SourceStatuses(ctx context.Context) ([]intel.SourceStatus, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT data FROM intel_sources`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []intel.SourceStatus{}
	for rows.Next() {
		var st intel.SourceStatus
		if err := scanJSON(rows, &st); err != nil {
			return nil, err
		}
		out = append(out, st)
	}
	return out, rows.Err()
}

func scanJSON(rows *sql.Rows, v any) error {
	var data string
	if err := rows.Scan(&data); err != nil {
		return err
	}
	return json.Unmarshal([]byte(data), v)
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func limitOr(n int) int {
	if n <= 0 || n > 20000 {
		return 200
	}
	return n
}

// likeEscape makes user text literal inside a LIKE pattern.
func likeEscape(s string) string {
	r := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)
	return r.Replace(s)
}
