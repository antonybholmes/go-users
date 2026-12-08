package aws

import (
	"context"
	"fmt"

	sysdb "github.com/antonybholmes/go-sys/db"
	"github.com/antonybholmes/go-users"
	"github.com/antonybholmes/go-users/aws"
	awsweb "github.com/antonybholmes/go-web/aws"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

type (
	UserS3DBStore struct {
		Pool     *pgxpool.Pool
		Bucket   *awsweb.S3Bucket
		dbBucket *awsweb.S3DBBucket
	}
)

const (
	InsertBucketSql = `
		INSERT INTO s3.buckets ( name, display_name, region ) 
		VALUES (@name, @display_name, @region ) 
		ON CONFLICT (name) DO UPDATE
		SET updated_at = NOW()
		RETURNING id, name, display_name, region, created_at, updated_at
	`

	GetBucketSql = `SELECT 
		id,
		name,
		display_name,
		region,
		created_at,
		updated_at 
		FROM 
		s3.buckets WHERE 
		id = @id::uuid`

	FindBucketSql = `SELECT 
		id,
		name,
		display_name,
		region,
		created_at,
		updated_at 
		FROM 
		s3.buckets WHERE 
		name LIKE @search OR display_name LIKE @search`

	InsertObjectSql = `INSERT INTO s3.objects 
		(id, user_id, bucket_id, object_key, filename, content_type, size_bytes)
		VALUES 
		(@id::uuid, @user_id::uuid, @bucket_id::uuid, @object_key, @filename, @content_type, @size_bytes)
		ON CONFLICT (id) DO NOTHING`
)

// Handles creating db entries from s3 objects
func NewUserS3DBStore(pool *pgxpool.Pool, bucket *awsweb.S3Bucket) *UserS3DBStore {
	return &UserS3DBStore{
		Pool:   pool,
		Bucket: bucket,
	}
}

func (s *UserS3DBStore) InsertBucket(ctx context.Context) (*awsweb.S3DBBucket, error) {
	if s.dbBucket != nil {
		return s.dbBucket, nil
	}

	txRun := sysdb.NewTxRun(s.Pool)

	if err := txRun.RunTx(ctx, func(ctx context.Context, tx pgx.Tx) error {
		b, err := InsertBucketTx(ctx, tx, s.Bucket)

		// If no error assign the returned bucket to the outer variable.
		if err == nil {
			s.dbBucket = b
		}

		return err
	}); err != nil {
		return nil, err
	}

	// Once inserted, return the bucket.
	return s.dbBucket, nil
}

func (s *UserS3DBStore) InsertBucketTx(ctx context.Context, tx pgx.Tx) (*awsweb.S3DBBucket, error) {
	if s.dbBucket != nil {
		return s.dbBucket, nil
	}

	var err error
	s.dbBucket, err = InsertBucketTx(ctx, tx, s.Bucket)

	if err != nil {
		return nil, err
	}

	// If no error assign the returned bucket to the outer variable.
	// s.dbBucket is already assigned above, no need to reassign.

	// Once inserted, return the bucket.
	return s.dbBucket, nil
}

// func (s *UserS3DBStore) GetBucket(ctx context.Context, id string) (*awsweb.S3DBBucket, error) {
// 	row := s.Pool.QueryRow(ctx, GetBucketSql, pgx.NamedArgs{"id": id})
// 	bucket := awsweb.S3DBBucket{}
// 	err := row.Scan(&bucket.ID, &bucket.Name, &bucket.DisplayName, &bucket.Region, &bucket.CreatedAt, &bucket.UpdatedAt)

// 	if err != nil {
// 		return nil, fmt.Errorf("find bucket: %w", err)
// 	}

// 	return &bucket, nil
// }

func (s *UserS3DBStore) InsertObject(ctx context.Context,
	user *users.User,
	object *aws.UserS3DBObject) error {
	txRun := sysdb.NewTxRun(s.Pool)

	return txRun.RunTx(ctx,
		func(ctx context.Context, tx pgx.Tx) error {
			bucket, err := s.InsertBucketTx(ctx, tx)
			if err != nil {
				return err
			}

			return InsertS3ObjectTx(ctx, tx, user, bucket, object)
		})
}

// Transactional version of InsertBucket that uses an existing transaction.
func InsertBucketTx(ctx context.Context, tx pgx.Tx, bucket *awsweb.S3Bucket) (*awsweb.S3DBBucket, error) {

	args := pgx.NamedArgs{
		"name":         bucket.Name,
		"display_name": bucket.DisplayName,
		"region":       bucket.Region,
	}

	row := tx.QueryRow(ctx, InsertBucketSql, args)
	ret := awsweb.S3DBBucket{}
	err := row.Scan(&ret.ID, &ret.Name, &ret.DisplayName, &ret.Region, &ret.CreatedAt, &ret.UpdatedAt)
	if err != nil {
		return nil, fmt.Errorf("insert bucket: %w", err)
	}

	// Once inserted, return the bucket.
	return &ret, nil
}

// Insert a record for an s3 object within an existing transaction.
func InsertS3ObjectTx(ctx context.Context,
	tx pgx.Tx,
	user *users.User,
	bucket *awsweb.S3DBBucket,
	object *aws.UserS3DBObject) error {
	args := pgx.NamedArgs{
		"id":           object.ID,
		"user_id":      user.ID,
		"bucket_id":    bucket.ID,
		"object_key":   object.Key,
		"filename":     object.Name,
		"content_type": object.ContentType,
		"size_bytes":   object.Size,
	}

	_, err := tx.Exec(ctx, InsertObjectSql, args)

	if err != nil {
		return fmt.Errorf("insert object: %w", err)
	}

	return nil
}
