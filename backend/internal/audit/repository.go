package audit

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// webhookThrottleWindow bounds how often a webhook fires for the same
// IP+action combination. Without it, a flood of identical high-risk events
// (e.g. repeated failed /auth/refresh attempts from one IP) can exhaust the
// outbound webhook channel — Slack will rate-limit or disable the endpoint,
// killing the alerting channel for everything else. (ISSUE_LIST #94)
const webhookThrottleWindow = time.Minute

type Entry struct {
	UserID    *string
	Action    string
	Resource  string
	IPAddress string
	UserAgent string
	Metadata  map[string]any
}

// encrypter is the subset of secrets.Client used by Repository.
// *secrets.Client satisfies it directly.
type encrypter interface {
	EncryptData(ctx context.Context, plaintext string) (string, error)
	DecryptData(ctx context.Context, ciphertext string) (string, error)
}

// IPLocator resolves an IP string to a country and city name.
// *geoip.Service satisfies this via a thin closure wrapper (see main.go).
type IPLocator func(ip string) (country, city string)

type SettingsReader interface {
	GetBool(ctx context.Context, key string, defaultVal bool) bool
	GetString(ctx context.Context, key string, defaultVal string) string
}

type Repository struct {
	db            *pgxpool.Pool
	secClient     encrypter
	locator       IPLocator
	settings      SettingsReader
	webhookClient *http.Client
	// internalNetworks must not be reached by webhooks, like private addresses.
	internalNetworks []*net.IPNet

	webhookThrottleMu sync.Mutex
	webhookThrottle   map[string]time.Time
}

// shouldDispatchWebhook reports whether a webhook should fire for this
// IP+action combination, throttling repeats within webhookThrottleWindow.
// (ISSUE_LIST #94)
func (r *Repository) shouldDispatchWebhook(ip, action string) bool {
	key := ip + "|" + action
	now := time.Now()

	r.webhookThrottleMu.Lock()
	defer r.webhookThrottleMu.Unlock()

	if r.webhookThrottle == nil {
		r.webhookThrottle = make(map[string]time.Time)
	}
	if last, ok := r.webhookThrottle[key]; ok && now.Sub(last) < webhookThrottleWindow {
		return false
	}
	r.webhookThrottle[key] = now

	// Opportunistically prune expired entries so the map can't grow unbounded
	// under many distinct source IPs.
	if len(r.webhookThrottle) > 1000 {
		for k, t := range r.webhookThrottle {
			if now.Sub(t) >= webhookThrottleWindow {
				delete(r.webhookThrottle, k)
			}
		}
	}
	return true
}

func NewRepository(db *pgxpool.Pool) *Repository {
	return &Repository{db: db}
}

// SetInternalNetworks names further networks that webhooks must not reach.
func (r *Repository) SetInternalNetworks(networks []*net.IPNet) {
	r.internalNetworks = networks
}

func (r *Repository) SetSecretsClient(c encrypter) {
	r.secClient = c
}

func (r *Repository) SetIPLocator(fn IPLocator) {
	r.locator = fn
}

func (r *Repository) SetSettingsReader(s SettingsReader) {
	r.settings = s
}

// SetWebhookClient overrides the HTTP client used for webhook dispatch.
// Intended for tests that need to target a local httptest.Server.
func (r *Repository) SetWebhookClient(c *http.Client) {
	r.webhookClient = c
}

func (r *Repository) Log(ctx context.Context, e Entry) error {
	if r.locator != nil && e.IPAddress != "" {
		if country, city := r.locator(e.IPAddress); country != "" {
			if e.Metadata == nil {
				e.Metadata = map[string]any{}
			}
			e.Metadata["location"] = map[string]any{"country": country, "city": city}
		}
	}

	var meta []byte
	if len(e.Metadata) > 0 {
		var err error
		if r.secClient != nil {
			outcome := e.Metadata["outcome"]
			status := e.Metadata["status"]
			location := e.Metadata["location"]
			reason := e.Metadata["reason"]
			anomalyType := e.Metadata["anomaly_type"]
			riskScore := e.Metadata["risk_score"]

			sensitiveMeta := make(map[string]any)
			for k, v := range e.Metadata {
				if k != "outcome" && k != "status" && k != "location" && k != "reason" && k != "anomaly_type" && k != "risk_score" {
					sensitiveMeta[k] = v
				}
			}

			sensBytes, err := json.Marshal(sensitiveMeta)
			if err != nil {
				return fmt.Errorf("marshal sensitive metadata: %w", err)
			}

			ciphertext, err := r.secClient.EncryptData(ctx, string(sensBytes))
			if err != nil {
				return fmt.Errorf("encrypt audit metadata: %w", err)
			}

			dbMeta := map[string]any{
				"payload": ciphertext,
			}
			if outcome != nil {
				dbMeta["outcome"] = outcome
			}
			if status != nil {
				dbMeta["status"] = status
			}
			if location != nil {
				dbMeta["location"] = location
			}
			if reason != nil {
				dbMeta["reason"] = reason
			}
			if anomalyType != nil {
				dbMeta["anomaly_type"] = anomalyType
			}
			if riskScore != nil {
				dbMeta["risk_score"] = riskScore
			}

			meta, err = json.Marshal(dbMeta)
			if err != nil {
				return fmt.Errorf("marshal db metadata: %w", err)
			}
		} else {
			meta, err = json.Marshal(e.Metadata)
			if err != nil {
				return fmt.Errorf("marshal audit metadata: %w", err)
			}
		}
	}
	_, err := r.db.Exec(ctx, `
		INSERT INTO audit_logs (user_id, action, resource, ip_address, user_agent, metadata)
		VALUES ($1, $2, $3, $4, $5, $6)
	`, e.UserID, e.Action, e.Resource, nullStr(e.IPAddress), nullStr(e.UserAgent), meta)
	if err != nil {
		return fmt.Errorf("insert audit log: %w", err)
	}

	if r.settings != nil && r.settings.GetBool(ctx, "webhook_enabled", false) {
		url := r.settings.GetString(ctx, "webhook_url", "")
		if url != "" && isHighRiskEvent(e) && r.shouldDispatchWebhook(e.IPAddress, e.Action) {
			go func(entry Entry) {
				bgCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				_ = r.sendWebhook(bgCtx, url, entry)
			}(e)
		}
	}

	return nil
}

// EntryRow is the read model for audit log listing.
type EntryRow struct {
	ID        string         `json:"id"`
	UserID    *string        `json:"user_id"`
	UserEmail *string        `json:"user_email"`
	Action    string         `json:"action"`
	Resource  string         `json:"resource"`
	IPAddress *string        `json:"ip_address"`
	UserAgent *string        `json:"user_agent"`
	Metadata  map[string]any `json:"metadata"`
	CreatedAt string         `json:"created_at"`
}

// ListParams configures pagination, sorting, and filtering for List.
type ListParams struct {
	Limit              int
	MaxLimit           int
	Offset             int
	SortBy             string // created_at | action | user_id | resource
	SortDir            string // asc | desc
	Action             string // ILIKE filter
	UserID             string // exact match
	Resource           string // ILIKE filter
	Outcome            string // success | failure
	SecurityEventsOnly bool   // when true, only return auth/mfa/session/login prefixed events
}

// ListResult holds one page of audit entries and the total matching count.
type ListResult struct {
	Entries []EntryRow
	Total   int
}

var auditSortCols = map[string]string{
	"created_at": "created_at",
	"action":     "action",
	"user_id":    "user_id",
	"resource":   "resource",
}

const defaultListLimit = 25
const defaultMaxListLimit = 200

func normalizeListLimit(p ListParams) int {
	maxLimit := p.MaxLimit
	if maxLimit <= 0 {
		maxLimit = defaultMaxListLimit
	}
	if p.Limit <= 0 {
		return defaultListLimit
	}
	if p.Limit > maxLimit {
		return maxLimit
	}
	return p.Limit
}

// List returns a filtered, sorted, paginated page of audit entries with the total count.
func (r *Repository) List(ctx context.Context, p ListParams) (ListResult, error) {
	p.Limit = normalizeListLimit(p)
	col, ok := auditSortCols[p.SortBy]
	if !ok {
		col = "created_at"
	}
	dir := "DESC"
	if strings.EqualFold(p.SortDir, "asc") {
		dir = "ASC"
	}

	var conds []string
	var args []any
	n := 1

	if p.Action != "" {
		conds = append(conds, fmt.Sprintf("a.action ILIKE $%d", n))
		args = append(args, "%"+p.Action+"%")
		n++
	}
	if p.UserID != "" {
		conds = append(conds, fmt.Sprintf("a.user_id::text = $%d", n))
		args = append(args, p.UserID)
		n++
	}
	if p.Resource != "" {
		conds = append(conds, fmt.Sprintf("a.resource ILIKE $%d", n))
		args = append(args, "%"+p.Resource+"%")
		n++
	}
	if p.Outcome != "" {
		conds = append(conds, fmt.Sprintf("a.metadata->>'outcome' = $%d", n))
		args = append(args, p.Outcome)
		n++
	}
	if p.SecurityEventsOnly {
		conds = append(conds, "a.action ~ '^(auth|mfa|session|login|user)\\.'")
	}

	where := ""
	if len(conds) > 0 {
		where = "WHERE " + strings.Join(conds, " AND ")
	}

	var total int
	if err := r.db.QueryRow(ctx,
		fmt.Sprintf(`SELECT COUNT(*) FROM audit_logs a LEFT JOIN users u ON u.id = a.user_id %s`, where),
		args...,
	).Scan(&total); err != nil {
		return ListResult{}, err
	}

	dataArgs := append(append([]any{}, args...), p.Limit, p.Offset)
	rows, err := r.db.Query(ctx, fmt.Sprintf(`
		SELECT a.id::text,
		       a.user_id::text,
		       u.email,
		       a.action,
		       a.resource,
		       host(a.ip_address),
		       a.user_agent,
		       COALESCE(a.metadata, '{}'::jsonb),
		       to_char(a.created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"')
		FROM audit_logs a
		LEFT JOIN users u ON u.id = a.user_id
		%s
		ORDER BY a.%s %s
		LIMIT $%d OFFSET $%d
	`, where, col, dir, n, n+1), dataArgs...)
	if err != nil {
		return ListResult{}, err
	}
	defer rows.Close()

	entries := make([]EntryRow, 0)
	for rows.Next() {
		var e EntryRow
		var metadata []byte
		if err := rows.Scan(&e.ID, &e.UserID, &e.UserEmail, &e.Action, &e.Resource, &e.IPAddress, &e.UserAgent, &metadata, &e.CreatedAt); err != nil {
			return ListResult{}, err
		}
		if r.secClient != nil && e.UserEmail != nil {
			decryptedEmail, err := r.secClient.DecryptData(ctx, *e.UserEmail)
			if err != nil {
				return ListResult{}, fmt.Errorf("decrypt audit user email: %w", err)
			}
			e.UserEmail = &decryptedEmail
		}
		if err := json.Unmarshal(metadata, &e.Metadata); err != nil {
			return ListResult{}, fmt.Errorf("decode audit metadata: %w", err)
		}
		if r.secClient != nil {
			if payload, exists := e.Metadata["payload"]; exists {
				payloadStr, ok := payload.(string)
				if !ok || payloadStr == "" {
					return ListResult{}, fmt.Errorf("decode encrypted audit metadata: payload must be a non-empty string")
				}
				decryptedStr, err := r.secClient.DecryptData(ctx, payloadStr)
				if err != nil {
					return ListResult{}, fmt.Errorf("decrypt audit metadata: %w", err)
				}
				var decryptedMeta map[string]any
				if err := json.Unmarshal([]byte(decryptedStr), &decryptedMeta); err != nil {
					return ListResult{}, fmt.Errorf("decode decrypted audit metadata: %w", err)
				}
				delete(e.Metadata, "payload")
				for k, v := range decryptedMeta {
					if _, trustedField := e.Metadata[k]; !trustedField {
						e.Metadata[k] = v
					}
				}
			}
		}
		entries = append(entries, e)
	}
	return ListResult{Entries: entries, Total: total}, rows.Err()
}

func nullStr(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

type TrendPoint struct {
	Date    string `json:"date"`
	Success int    `json:"success"`
	Failure int    `json:"failure"`
}

// Trends aggregates audit logs by day over the last 7 days, splitting into success vs failure.
func (r *Repository) Trends(ctx context.Context) ([]TrendPoint, error) {
	rows, err := r.db.Query(ctx, `
		SELECT to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD') AS day,
		       COUNT(*) FILTER (WHERE metadata->>'outcome' = 'success') AS success,
		       COUNT(*) FILTER (WHERE metadata->>'outcome' = 'failure') AS failure
		FROM audit_logs
		WHERE created_at >= NOW() - INTERVAL '7 days'
		GROUP BY day
		ORDER BY day ASC
	`)
	if err != nil {
		return nil, fmt.Errorf("query audit trends: %w", err)
	}
	defer rows.Close()

	counts := make(map[string]TrendPoint)
	for rows.Next() {
		var day string
		var success, failure int
		if err := rows.Scan(&day, &success, &failure); err != nil {
			return nil, fmt.Errorf("scan trend row: %w", err)
		}
		counts[day] = TrendPoint{Date: day, Success: success, Failure: failure}
	}

	var points []TrendPoint
	now := time.Now().UTC()
	for i := 6; i >= 0; i-- {
		dayStr := now.AddDate(0, 0, -i).Format("2006-01-02")
		if p, ok := counts[dayStr]; ok {
			points = append(points, p)
		} else {
			points = append(points, TrendPoint{Date: dayStr, Success: 0, Failure: 0})
		}
	}

	return points, nil
}
