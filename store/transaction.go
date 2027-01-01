package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/go-sql-driver/mysql"
)

// setting is a column of session_scopes. The scoped views read it to decide which
// rows the current transaction may see and write.
type setting string

const (
	organizationScope  setting = "organization_id"
	userScope          setting = "user_id"
	nativeSessionScope setting = "native_session_digest"
	pushWorkerScope    setting = "push_worker"
)

type scopes map[setting]any

// tx is one scoped transaction. Its session_scopes row is written before the first
// statement that needs it and deleted before COMMIT, so no other transaction and no
// later user of the pooled connection can ever see it.
type tx struct {
	inner   *sql.Tx
	pending scopes
	scoped  bool
}

func begin(ctx context.Context, pool *sql.DB) (*tx, error) {
	if pool == nil {
		return nil, errors.New("database is not configured")
	}
	inner, err := pool.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	return &tx{inner: inner, pending: scopes{}}, nil
}

// scope changes what the rest of the transaction may see. Settings that are not
// named keep their value. The next statement sends all changes together.
func (t *tx) scope(_ context.Context, change scopes) error {
	maps.Copy(t.pending, change)
	return nil
}

func (t *tx) applyScope(ctx context.Context) error {
	if t.scoped && len(t.pending) == 0 {
		return nil
	}
	names := slices.Sorted(maps.Keys(t.pending))
	values := make([]any, len(names))
	for i, name := range names {
		values[i] = t.pending[name]
	}
	var statement string
	if t.scoped {
		assignments := make([]string, len(names))
		for i, name := range names {
			assignments[i] = string(name) + " = ?"
		}
		statement = `UPDATE session_scopes SET ` + strings.Join(assignments, ", ") + ` WHERE connection_id = CONNECTION_ID()`
	} else {
		columns, marks := "", ""
		for _, name := range names {
			columns, marks = columns+", "+string(name), marks+", ?"
		}
		statement = `INSERT INTO session_scopes (connection_id` + columns + `) VALUES (CONNECTION_ID()` + marks + `)`
	}
	result, err := t.inner.ExecContext(ctx, statement, values...)
	if err != nil {
		return fmt.Errorf("scope transaction: %w", err)
	}
	if count, err := result.RowsAffected(); err != nil || count != 1 {
		return errors.New("transaction scope is missing")
	}
	t.scoped, t.pending = true, scopes{}
	return nil
}

func (t *tx) Commit(ctx context.Context) error {
	if t.scoped {
		if _, err := t.inner.ExecContext(ctx, `DELETE FROM session_scopes WHERE connection_id = CONNECTION_ID()`); err != nil {
			return err
		}
	}
	return t.inner.Commit()
}

// Rollback is safe to defer. It does nothing after Commit.
func (t *tx) Rollback(context.Context) error { return t.inner.Rollback() }

type commandTag int64

func (c commandTag) RowsAffected() int64 { return int64(c) }

func (t *tx) Exec(ctx context.Context, query string, values ...any) (commandTag, error) {
	if err := t.applyScope(ctx); err != nil {
		return 0, err
	}
	query, values = rebind(query, values)
	result, err := t.inner.ExecContext(ctx, query, values...)
	if err != nil {
		return 0, err
	}
	count, err := result.RowsAffected()
	return commandTag(count), err
}

func (t *tx) Query(ctx context.Context, query string, values ...any) (*sql.Rows, error) {
	if err := t.applyScope(ctx); err != nil {
		return nil, err
	}
	query, values = rebind(query, values)
	return t.inner.QueryContext(ctx, query, values...)
}

func (t *tx) QueryRow(ctx context.Context, query string, values ...any) scanner {
	if err := t.applyScope(ctx); err != nil {
		return failedRow{err}
	}
	query, values = rebind(query, values)
	return t.inner.QueryRowContext(ctx, query, values...)
}

// rebind turns numbered parameters ($1, $2) outside string literals into the
// positional ones that MySQL needs. A number may appear more than once.
func rebind(query string, values []any) (string, []any) {
	if !strings.Contains(query, "$") {
		return query, values
	}
	var text strings.Builder
	ordered, quoted := make([]any, 0, len(values)), false
	for i := 0; i < len(query); i++ {
		if query[i] == '\'' {
			quoted = !quoted
		}
		if quoted || query[i] != '$' {
			text.WriteByte(query[i])
			continue
		}
		number, end := 0, i+1
		for end < len(query) && query[end] >= '0' && query[end] <= '9' {
			number, end = number*10+int(query[end]-'0'), end+1
		}
		if number < 1 || number > len(values) {
			// Leave it in place. The server then rejects the statement.
			text.WriteByte('$')
			continue
		}
		text.WriteByte('?')
		ordered = append(ordered, values[number-1])
		i = end - 1
	}
	return text.String(), ordered
}

func errorNumber(err error) uint16 {
	var problem *mysql.MySQLError
	if errors.As(err, &problem) {
		return problem.Number
	}
	return 0
}

// isBusy reports a NOWAIT conflict, a deadlock or a lock timeout. The whole
// operation must be retried.
func isBusy(err error) bool {
	switch errorNumber(err) {
	case 1205, 1213, 3572:
		return true
	}
	return false
}

type scanner interface{ Scan(...any) error }

type failedRow struct{ err error }

func (f failedRow) Scan(...any) error { return f.err }

// returning runs a change and then reads the changed row, because MySQL has no
// RETURNING. The row is sql.ErrNoRows when the change matched nothing. The changed row
// stays locked, so the read sees exactly this change.
func (t *tx) returning(ctx context.Context, change string, values []any, read string, key ...any) scanner {
	command, err := t.Exec(ctx, change, values...)
	if err != nil {
		return failedRow{err}
	}
	if command.RowsAffected() == 0 {
		return failedRow{sql.ErrNoRows}
	}
	return t.QueryRow(ctx, read, key...)
}

func collect[T any](rows *sql.Rows, scan func(scanner) (T, error)) ([]T, error) {
	defer rows.Close()
	values := []T{}
	for rows.Next() {
		value, err := scan(rows)
		if err != nil {
			return nil, err
		}
		values = append(values, value)
	}
	return values, rows.Err()
}

// scanID reads a row with one ID. "return id, row.Scan(&id)" would leave the order of both open.
func scanID(row scanner) (string, error) {
	var id string
	err := row.Scan(&id)
	return id, err
}

// databaseClock advances inside a transaction, unlike NOW.
func databaseClock(ctx context.Context, transaction *tx) (time.Time, error) {
	var now time.Time
	if err := transaction.QueryRow(ctx, `SELECT SYSDATE(6)`).Scan(&now); err != nil {
		return time.Time{}, fmt.Errorf("read database clock: %w", err)
	}
	return now.UTC(), nil
}
