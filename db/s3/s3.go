package s3

import (
	"context"
	"fmt"
	"time"

	"github.com/antonybholmes/go-sys/db"
	"github.com/antonybholmes/go-sys/log"
	"github.com/antonybholmes/go-users/aws"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

type (
	S3Bucket struct {
		ID        string    `db:"id" json:"id"`
		Name      string    `db:"name" json:"name"`
		CreatedAt time.Time `db:"created_at" json:"created_at,omitempty"`
		UpdatedAt time.Time `db:"updated_at" json:"updated_at,omitempty"`
	}

	UserS3DBStore struct {
		Pool *pgxpool.Pool
	}
)

const (
	InsertBucketSql = `
		INSERT INTO s3.buckets ( name ) 
		VALUES (@name) 
		ON CONFLICT (name) DO UPDATE
		SET updated_at = NOW()
		RETURNING id, name, created_at, updated_at
	`

	FindBucketSql = `SELECT 
		id,
		name,
		created_at,
		updated_at 
		FROM 
		s3.buckets WHERE 
		id = @id::uuid OR name = @id`

	InsertObjectSql = `INSERT INTO s3.objects 
		(id, bucket_id, object_key, filename, content_type, size_bytes)
		VALUES 
		(@id::uuid, @bucket_id::uuid, @object_key, @filename, @content_type, @size_bytes)
		ON CONFLICT (id) DO NOTHING`
)

// Handles creating db entries from s3 objects
func NewUserS3DBStore(pool *pgxpool.Pool) *UserS3DBStore {
	return &UserS3DBStore{
		Pool: pool,
	}
}

func (s *UserS3DBStore) InsertBucket(ctx context.Context, name string) (*S3Bucket, error) {
	var bucket *S3Bucket = nil

	err := db.RunTx(ctx, s.Pool, func(ctx context.Context, tx pgx.Tx) error {
		b, err := InsertBucketTx(ctx, tx, name)

		// If no error assign the returned bucket to the outer variable.
		if err == nil {
			bucket = b
		}

		return err
	})

	// Once inserted, return the bucket.
	return bucket, err
}

func (s *UserS3DBStore) FindBucket(ctx context.Context, id string) (*S3Bucket, error) {
	row := s.Pool.QueryRow(ctx, FindBucketSql, pgx.NamedArgs{"id": id})
	bucket := S3Bucket{}
	err := row.Scan(&bucket.ID, &bucket.Name, &bucket.CreatedAt, &bucket.UpdatedAt)

	if err != nil {
		return nil, fmt.Errorf("find bucket: %w", err)
	}

	return &bucket, nil
}

func (s *UserS3DBStore) InsertObject(ctx context.Context, bucket *S3Bucket, object *aws.S3Object) error {
	return db.RunTx(ctx, s.Pool, func(ctx context.Context, tx pgx.Tx) error {
		return InsertObjectTx(ctx, tx, bucket, object)
	})

}

// Transactional version of InsertBucket that uses an existing transaction.
func InsertBucketTx(ctx context.Context, tx pgx.Tx, name string) (*S3Bucket, error) {
	log.Debug().Msgf("Inserting bucket:  %s", InsertBucketSql)

	args := pgx.NamedArgs{
		"name": name,
	}

	row := tx.QueryRow(ctx, InsertBucketSql, args)
	bucket := S3Bucket{}
	err := row.Scan(&bucket.ID, &bucket.Name, &bucket.CreatedAt, &bucket.UpdatedAt)
	if err != nil {
		return nil, fmt.Errorf("insert bucket: %w", err)
	}

	// Once inserted, return the bucket.
	return &bucket, nil
}

// Insert a record for an s3 object within an existing transaction.
func InsertObjectTx(ctx context.Context, tx pgx.Tx, bucket *S3Bucket, object *aws.S3Object) error {
	args := pgx.NamedArgs{
		"id":           object.ID,
		"bucket_id":    bucket.ID,
		"object_key":   object.ObjectKey,
		"filename":     object.Filename,
		"content_type": object.ContentType,
		"size_bytes":   object.Size,
	}

	_, err := tx.Exec(ctx, InsertObjectSql, args)

	if err != nil {
		return fmt.Errorf("insert object: %w", err)
	}

	return nil
}
