package aws

import (
	"context"
	"fmt"

	sysdb "github.com/antonybholmes/go-sys/db"
	"github.com/antonybholmes/go-users/aws"
	userdb "github.com/antonybholmes/go-users/db"
	"github.com/antonybholmes/go-users/files"
	awsweb "github.com/antonybholmes/go-web/aws"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

type (
	UserS3DBStore struct {
		UserFileDB *userdb.UserFileDBStore
		Bucket     *awsweb.S3Bucket
		dbBucket   *aws.UserS3Bucket
	}
)

const (
	InsertBucketSql = `
		INSERT INTO files.s3_buckets ( name, display_name, region ) 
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
		files.s3_buckets WHERE 
		id = @id::uuid`

	FindBucketSql = `SELECT 
		id,
		name,
		display_name,
		region,
		created_at,
		updated_at 
		FROM 
		files.s3_buckets WHERE 
		name LIKE @search OR display_name LIKE @search`

	InsertObjectSql = `INSERT INTO files.s3_objects 
		(id, file_id, bucket_id, object_key)
		VALUES 
		(@id::uuid, @file_id::uuid, @bucket_id::uuid, @object_key)
		ON CONFLICT (id) DO NOTHING`
)

// Handles creating db entries from s3 objects
func NewUserS3DBStore(userFileDB *userdb.UserFileDBStore, bucket *awsweb.S3Bucket) *UserS3DBStore {
	return &UserS3DBStore{
		UserFileDB: userFileDB,
		Bucket:     bucket,
	}
}

func (s *UserS3DBStore) Pool() *pgxpool.Pool {
	return s.UserFileDB.Pool
}

func (s *UserS3DBStore) InsertBucket(ctx context.Context) (*aws.UserS3Bucket, error) {
	if s.dbBucket != nil {
		return s.dbBucket, nil
	}

	txRun := sysdb.NewTxRun(s.Pool())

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

func (s *UserS3DBStore) InsertBucketTx(ctx context.Context, tx pgx.Tx) (*aws.UserS3Bucket, error) {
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
	file *files.UserFile) error {
	txRun := sysdb.NewTxRun(s.UserFileDB.Pool)

	return txRun.RunTx(ctx,
		func(ctx context.Context, tx pgx.Tx) error {

			return s.InsertS3ObjectTx(ctx, tx, file)
		})
}

// Transactional version of InsertBucket that uses an existing transaction.
func InsertBucketTx(ctx context.Context, tx pgx.Tx, bucket *awsweb.S3Bucket) (*aws.UserS3Bucket, error) {

	args := pgx.NamedArgs{
		"name":         bucket.Name,
		"display_name": bucket.DisplayName,
		"region":       bucket.Region,
	}

	row := tx.QueryRow(ctx, InsertBucketSql, args)
	ret := aws.UserS3Bucket{}
	err := row.Scan(&ret.ID, &ret.Name, &ret.DisplayName, &ret.Region, &ret.CreatedAt, &ret.UpdatedAt)
	if err != nil {
		return nil, fmt.Errorf("insert bucket: %w", err)
	}

	// Once inserted, return the bucket.
	return &ret, nil
}

// Insert a record for an s3 object within an existing transaction.
func (s *UserS3DBStore) InsertS3ObjectTx(ctx context.Context,
	tx pgx.Tx,
	file *files.UserFile) error {

	// First create a file entry
	err := userdb.InsertFileTx(ctx, tx, file)

	if err != nil {
		return fmt.Errorf("insert file: %w", err)
	}

	// if no S3 object is associated with the file, nothing more to do
	if file.S3Object == nil {
		return nil
	}

	bucket, err := s.InsertBucketTx(ctx, tx)

	if err != nil {
		return fmt.Errorf("insert bucket: %w", err)
	}

	args := pgx.NamedArgs{
		"id":         file.S3Object.ID,
		"file_id":    file.ID,
		"bucket_id":  bucket.ID,
		"object_key": file.S3Object.Key,
		//"filename":     object.File.Filename,
		//"content_type": object.ContentType,
		//"size_bytes":   object.Size,
	}

	_, err = tx.Exec(ctx, InsertObjectSql, args)

	if err != nil {
		return fmt.Errorf("insert object: %w", err)
	}

	return nil
}
