// Package store keeps the relay's requests, grants and activity in the c6s MySQL
// schema. It reads and writes only what Grants allows.
package store

import (
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"errors"
	"net"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/go-sql-driver/mysql"
)

const (
	connectTimeout = 5 * time.Second
	idleTimeout    = 5 * time.Minute
)

// Open prepares a pool for a mysql:// URL. It connects at the first use.
func Open(databaseURL string, maxConnections int) (*sql.DB, error) {
	config, err := parseURL(databaseURL)
	if err != nil {
		return nil, err
	}
	if maxConnections < 1 {
		return nil, errors.New("database connection limit is invalid")
	}
	connector, err := mysql.NewConnector(config)
	if err != nil {
		return nil, errors.New("database configuration is invalid")
	}
	pool := sql.OpenDB(connector)
	pool.SetMaxOpenConns(maxConnections)
	pool.SetMaxIdleConns(maxConnections)
	pool.SetConnMaxIdleTime(idleTimeout)
	return pool, nil
}

// parseURL accepts mysql://user:password@host:port/database?ca_file=/path.
// TLS with a verified server name is required except on a loopback address.
func parseURL(databaseURL string) (*mysql.Config, error) {
	invalid := errors.New("database configuration is invalid")
	endpoint, err := url.Parse(databaseURL)
	if err != nil || endpoint.Scheme != "mysql" || endpoint.User == nil || endpoint.Hostname() == "" || endpoint.Fragment != "" {
		return nil, invalid
	}
	database := strings.TrimPrefix(endpoint.Path, "/")
	if database == "" || strings.Contains(database, "/") {
		return nil, invalid
	}
	query, err := url.ParseQuery(endpoint.RawQuery)
	if err != nil {
		return nil, invalid
	}
	for name := range query {
		if name != "ca_file" {
			return nil, invalid
		}
	}
	port := endpoint.Port()
	if port == "" {
		port = "3306"
	}
	config := mysql.NewConfig()
	config.User = endpoint.User.Username()
	config.Passwd, _ = endpoint.User.Password()
	config.Net, config.Addr, config.DBName = "tcp", net.JoinHostPort(endpoint.Hostname(), port), database
	config.Timeout = connectTimeout
	config.Loc, config.ParseTime = time.UTC, true
	// Count matched rows, not only changed ones, and store microseconds.
	config.ClientFoundRows = true
	config.InterpolateParams = true
	config.Params = map[string]string{
		"time_zone":             "'+00:00'",
		"collation_connection":  "utf8mb4_0900_bin",
		"transaction_isolation": "'READ-COMMITTED'",
		"sql_mode":              "'STRICT_ALL_TABLES,NO_ZERO_DATE,NO_ZERO_IN_DATE,ERROR_FOR_DIVISION_BY_ZERO,NO_ENGINE_SUBSTITUTION,ONLY_FULL_GROUP_BY'",
	}
	if err := config.Apply(mysql.TimeTruncate(time.Microsecond)); err != nil {
		return nil, invalid
	}
	address := net.ParseIP(endpoint.Hostname())
	loopback := address != nil && address.IsLoopback()
	caFile := query.Get("ca_file")
	if loopback && caFile == "" {
		config.AllowNativePasswords = false
		config.TLSConfig = "preferred"
		return config, nil
	}
	config.TLS = &tls.Config{MinVersion: tls.VersionTLS13, ServerName: endpoint.Hostname()}
	if caFile != "" {
		authority, err := os.ReadFile(caFile)
		if err != nil {
			return nil, errors.New("database certificate authority could not be read")
		}
		config.TLS.RootCAs = x509.NewCertPool()
		if !config.TLS.RootCAs.AppendCertsFromPEM(authority) {
			return nil, errors.New("database certificate authority is invalid")
		}
	}
	return config, nil
}
