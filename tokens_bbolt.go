package caddyrift

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"

	bolt "go.etcd.io/bbolt"
)

var tokenBucket = []byte("tokens")

// bboltTokenStore is a bbolt-backed TokenStore. Pure Go, no CGO.
// bbolt is already a transitive dependency of Caddy (via certmagic),
// so this adds zero binary size.
type bboltTokenStore struct {
	db *bolt.DB
}

var _ TokenStore = (*bboltTokenStore)(nil)

func newBBoltTokenStore(path string) (*bboltTokenStore, error) {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("create db dir: %w", err)
	}
	db, err := bolt.Open(path, 0o600, &bolt.Options{Timeout: 5 * time.Second})
	if err != nil {
		return nil, fmt.Errorf("open bbolt: %w", err)
	}
	if err := db.Update(func(tx *bolt.Tx) error {
		_, err := tx.CreateBucketIfNotExists(tokenBucket)
		return err
	}); err != nil {
		db.Close()
		return nil, fmt.Errorf("init bucket: %w", err)
	}
	return &bboltTokenStore{db: db}, nil
}

func (s *bboltTokenStore) Validate(_ context.Context, token string) (*TokenInfo, bool) {
	hash := hashToken(token)
	var info TokenInfo
	err := s.db.View(func(tx *bolt.Tx) error {
		v := tx.Bucket(tokenBucket).Get([]byte(hash))
		if v == nil {
			return fmt.Errorf("not found")
		}
		return json.Unmarshal(v, &info)
	})
	if err != nil {
		return nil, false
	}
	if !info.ExpiresAt.IsZero() && time.Now().After(info.ExpiresAt) {
		return nil, false
	}
	return &info, true
}

func (s *bboltTokenStore) Issue(name string, ttl time.Duration, allowedTunnels []string) (string, error) {
	token, err := generateToken()
	if err != nil {
		return "", err
	}
	hash := hashToken(token)
	info := TokenInfo{
		Name:           name,
		TokenHash:      hash,
		AllowedTunnels: allowedTunnels,
		CreatedAt:      time.Now().UTC(),
	}
	if ttl > 0 {
		info.ExpiresAt = time.Now().Add(ttl).UTC()
	}
	data, err := json.Marshal(info)
	if err != nil {
		return "", fmt.Errorf("marshal token: %w", err)
	}
	if err := s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(tokenBucket)
		if err := b.ForEach(func(k, v []byte) error {
			var existing TokenInfo
			if err := json.Unmarshal(v, &existing); err != nil {
				return nil
			}
			if existing.Name == name {
				return fmt.Errorf("token with name %q already exists", name)
			}
			return nil
		}); err != nil {
			return err
		}
		return b.Put([]byte(hash), data)
	}); err != nil {
		return "", err
	}
	return token, nil
}

func (s *bboltTokenStore) Revoke(name string) error {
	var foundHash string
	err := s.db.View(func(tx *bolt.Tx) error {
		return tx.Bucket(tokenBucket).ForEach(func(k, v []byte) error {
			var info TokenInfo
			if err := json.Unmarshal(v, &info); err != nil {
				return nil
			}
			if info.Name == name {
				foundHash = string(k)
			}
			return nil
		})
	})
	if err != nil {
		return fmt.Errorf("scan tokens: %w", err)
	}
	if foundHash == "" {
		return fmt.Errorf("token %q not found", name)
	}
	return s.db.Update(func(tx *bolt.Tx) error {
		return tx.Bucket(tokenBucket).Delete([]byte(foundHash))
	})
}

func (s *bboltTokenStore) List() []TokenInfo {
	var result []TokenInfo
	if err := s.db.View(func(tx *bolt.Tx) error {
		return tx.Bucket(tokenBucket).ForEach(func(k, v []byte) error {
			var info TokenInfo
			if err := json.Unmarshal(v, &info); err != nil {
				return nil
			}
			result = append(result, TokenInfo{
				Name:           info.Name,
				AllowedTunnels: info.AllowedTunnels,
				CreatedAt:      info.CreatedAt,
				ExpiresAt:      info.ExpiresAt,
			})
			return nil
		})
	}); err != nil {
		fmt.Fprintf(os.Stderr, "caddy-rift: failed to list tokens: %v\n", err)
	}
	return result
}

func (s *bboltTokenStore) Close() error {
	return s.db.Close()
}

func (s *bboltTokenStore) CleanExpired() int {
	now := time.Now()
	var expired [][]byte
	if err := s.db.View(func(tx *bolt.Tx) error {
		return tx.Bucket(tokenBucket).ForEach(func(k, v []byte) error {
			var info TokenInfo
			if err := json.Unmarshal(v, &info); err != nil {
				return nil
			}
			if !info.ExpiresAt.IsZero() && now.After(info.ExpiresAt) {
				expired = append(expired, append([]byte(nil), k...))
			}
			return nil
		})
	}); err != nil {
		fmt.Fprintf(os.Stderr, "caddy-rift: failed to scan expired tokens: %v\n", err)
		return 0
	}
	if len(expired) == 0 {
		return 0
	}
	if err := s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(tokenBucket)
		for _, k := range expired {
			_ = b.Delete(k)
		}
		return nil
	}); err != nil {
		fmt.Fprintf(os.Stderr, "caddy-rift: failed to delete expired tokens: %v\n", err)
		return 0
	}
	return len(expired)
}
