package storage

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/dirirahmed/Net-Pulse/internal/models"
)

// ErrNotFound is returned for a scan that doesn't exist or isn't the caller's.
var ErrNotFound = errors.New("not found")

// SaveScan stores an on-demand scan and returns its id.
func (s *Store) SaveScan(ctx context.Context, r models.ScanRecord) (int64, error) {
	res, err := s.db.ExecContext(ctx, `INSERT INTO scans (ts, owner, target, host, open_ports, findings, worst, data)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		r.Time.Unix(), r.Owner, r.Target, r.Host, r.OpenPorts, r.Findings, r.Worst, string(r.Data))
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// GetScan returns one scan of owner ("" outside the public demo).
func (s *Store) GetScan(ctx context.Context, id int64, owner string) (models.ScanRecord, error) {
	var r models.ScanRecord
	var ts int64
	var data string
	err := s.db.QueryRowContext(ctx, `SELECT id, ts, owner, target, host, open_ports, findings, worst, data
		FROM scans WHERE id = ? AND owner = ?`, id, owner).
		Scan(&r.ID, &ts, &r.Owner, &r.Target, &r.Host, &r.OpenPorts, &r.Findings, &r.Worst, &data)
	if errors.Is(err, sql.ErrNoRows) {
		return r, ErrNotFound
	}
	r.Time, r.Data = time.Unix(ts, 0).UTC(), []byte(data)
	return r, err
}

// ListScans returns owner's newest scans first.
func (s *Store) ListScans(ctx context.Context, owner string, limit int) ([]models.ScanSummary, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, ts, target, host, open_ports, findings, worst
		FROM scans WHERE owner = ? ORDER BY ts DESC, id DESC LIMIT ?`, owner, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []models.ScanSummary{}
	for rows.Next() {
		var r models.ScanSummary
		var ts int64
		if err := rows.Scan(&r.ID, &ts, &r.Target, &r.Host, &r.OpenPorts, &r.Findings, &r.Worst); err != nil {
			return nil, err
		}
		r.Time = time.Unix(ts, 0).UTC()
		out = append(out, r)
	}
	return out, rows.Err()
}

// UpdateScanFindings refreshes the stored finding count after re-analysis.
func (s *Store) UpdateScanFindings(ctx context.Context, id int64, findings int, worst string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE scans SET findings = ?, worst = ? WHERE id = ?`, findings, worst, id)
	return err
}

// DeleteScan removes one of owner's scans.
func (s *Store) DeleteScan(ctx context.Context, id int64, owner string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM scans WHERE id = ? AND owner = ?`, id, owner)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}
