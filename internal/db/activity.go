package db

import (
	"context"
	"database/sql"
	"encoding/json"
)

type ActivityEntry struct {
	Kind      string          `json:"kind"`
	ID        int64           `json:"id"`
	CreatedAt string          `json:"created_at"`
	Status    string          `json:"status"`
	Item      json.RawMessage `json:"item"`
}

type ActivityPage struct {
	Items      []ActivityEntry `json:"items"`
	Page       int             `json:"page"`
	PageSize   int             `json:"page_size"`
	Total      int             `json:"total"`
	TotalPages int             `json:"total_pages"`
}

// Keep successful request receipts in the audit view. Show the tracked result
// in the combined view so the same core apply is not counted three times.
const activityEntries = `
WITH entries(kind, id, created_at, status, show_in_timeline) AS (
  SELECT 'task', id, created_at, status, NOT (
    type = 'core.apply' AND EXISTS (
      SELECT 1 FROM config_revisions r WHERE r.id = maintenance_operations.related_revision_id
        AND (maintenance_operations.status NOT IN ('failed','interrupted')
             OR r.status IN ('failed','interrupted','rolled_back','rollback_failed'))
    )
  ) FROM maintenance_operations
  UNION ALL
  SELECT 'config', id, created_at, status, 1 FROM config_revisions
  UNION ALL
  SELECT 'audit', id, created_at, outcome, NOT (
    action IN ('post /api/outbounds/import/preview', 'post /api/outbound-subscriptions/preview', 'post /api/certificates/preflight')
    OR (outcome IN ('accepted', 'succeeded') AND (
      action IN ('post /api/backups', 'post /api/xray/apply', 'post /api/singbox/apply')
      OR action LIKE 'post /api/backups/%/restore'
    ))
  ) FROM audit_events
), filtered AS (
  SELECT kind, id, created_at, status FROM entries
  WHERE kind = @filter
     OR (show_in_timeline AND (
          @filter IN ('', 'all')
          OR (@filter = 'running' AND kind <> 'audit' AND status IN ('queued','running','created','applying','rolling_back','retrying','pending'))
          OR (@filter = 'failed' AND status IN ('failed','interrupted','rollback_failed','rolled_back','failure','rejected','error','denied','partial'))
     ))
)
`

// Read the total and page within one snapshot. Only materialize payloads for
// the requested page, leaving apply attempts to the separate detail endpoint.
func (s *Store) ListActivity(ctx context.Context, filter string, page, pageSize int) (ActivityPage, error) {
	result := ActivityPage{Items: []ActivityEntry{}, Page: 1, PageSize: pageSize}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return result, err
	}
	defer tx.Rollback()
	arg := sql.Named("filter", filter)
	if err := tx.QueryRowContext(ctx, activityEntries+`SELECT COUNT(*) FROM filtered`, arg).Scan(&result.Total); err != nil {
		return result, err
	}
	result.TotalPages = (result.Total + pageSize - 1) / pageSize
	if result.Total == 0 {
		return result, nil
	}
	result.Page = min(page, result.TotalPages)
	rows, err := tx.QueryContext(ctx, activityEntries+`
SELECT p.kind, p.id, p.created_at, p.status,
  CASE p.kind
  WHEN 'task' THEN json_object('id', t.id, 'type', t.type, 'target', t.target,
    'requested_by', t.requested_by, 'status', t.status, 'stage', t.stage, 'progress', t.progress,
    'detail', t.detail, 'error_code', t.error_code, 'related_revision_id', t.related_revision_id,
    'retry_count', t.retry_count, 'created_at', t.created_at, 'started_at', t.started_at,
    'updated_at', t.updated_at, 'finished_at', t.finished_at)
  WHEN 'config' THEN json_object('id', c.id, 'reason', c.reason, 'source', c.source,
    'status', c.status, 'config_version', c.config_version, 'created_at', c.created_at,
    'completed_at', c.completed_at, 'error', c.error, 'parent_revision_id', COALESCE(c.parent_revision_id,0),
    'cores', json((SELECT json_group_array(json_object('core', core) ORDER BY id)
      FROM config_revision_cores WHERE revision_id = c.id)))
  WHEN 'audit' THEN json_object('id', a.id, 'actor', a.actor, 'action', a.action, 'target', a.target,
    'outcome', a.outcome, 'request_id', a.request_id, 'error_code', a.error_code, 'detail', a.detail,
    'related_operation_id', a.related_operation_id, 'related_revision_id', a.related_revision_id,
    'created_at', a.created_at)
  END
FROM (SELECT * FROM filtered ORDER BY created_at DESC, id DESC, kind LIMIT @limit OFFSET @offset) p
LEFT JOIN maintenance_operations t ON p.kind='task' AND p.id=t.id
LEFT JOIN config_revisions c ON p.kind='config' AND p.id=c.id
LEFT JOIN audit_events a ON p.kind='audit' AND p.id=a.id
ORDER BY p.created_at DESC, p.id DESC, p.kind`, arg, sql.Named("limit", pageSize), sql.Named("offset", (result.Page-1)*pageSize))
	if err != nil {
		return result, err
	}
	defer rows.Close()
	for rows.Next() {
		var entry ActivityEntry
		var item string
		if err := rows.Scan(&entry.Kind, &entry.ID, &entry.CreatedAt, &entry.Status, &item); err != nil {
			return result, err
		}
		entry.Item = json.RawMessage(item)
		result.Items = append(result.Items, entry)
	}
	return result, rows.Err()
}
