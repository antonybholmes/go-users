package aws

import (
	"context"
	"fmt"
	"io"

	"os"
	"path"
	"time"
	"uuid"

	sysdb "github.com/antonybholmes/go-sys/db"
	"github.com/antonybholmes/go-sys/log"
	"github.com/antonybholmes/go-users"
	"github.com/antonybholmes/go-users/files"
	awsweb "github.com/antonybholmes/go-web/aws"
)

type (
	S3ObjectStore struct {
		S3Store *awsweb.S3Store
		Prefix  string
	}

	UserS3Bucket struct {
		sysdb.UUIDEntity
		awsweb.S3Bucket
		// Shadows UUIDEntity.Name and exposes the bucket name in JSON.
		Name string `db:"name" json:"name"`
	}

	UserS3Object struct {
		sysdb.UUIDEntity
		File   *files.UserFile `json:"file,omitempty"`
		Bucket *UserS3Bucket   `json:"bucket,omitempty"`
		//User    string        `json:"user,omitempty"`
		//Content io.ReadSeeker `json:"-"`
		// Keys are stripped from public job representations.
		Key string `json:"key,omitempty"`
		//ContentType string `json:"contentType"`
		//Size        int64  `json:"bytes"`
	}
)

func NewUserS3Bucket(id uuid.UUID, bucket *awsweb.S3Bucket) (*UserS3Bucket, error) {
	if bucket == nil {
		return nil, fmt.Errorf("bucket is nil")
	}

	userBucket := UserS3Bucket{
		ID:        id,
		CreatedAt: time.Now().UTC(),
		UpdatedAt: time.Now().UTC(),

		Name:        bucket.Name,
		DisplayName: bucket.DisplayName,
		Region:      bucket.Region,
	}

	return &userBucket, nil
}

func NewS3ObjectStore(s3Store *awsweb.S3Store, prefix string) *S3ObjectStore {
	return &S3ObjectStore{
		S3Store: s3Store,
		Prefix:  awsweb.FormatPrefix(prefix),
	}
}

// NewS3ObjectFromLocal creates a new S3 file object from a local file path.
// It opens the file, retrieves its size, and prepares it for upload.
func (s *S3ObjectStore) NewS3ObjectFromLocal(user *users.User, key, filepath string) (*UserS3Object, error) {
	file, err := os.Open(filepath)
	if err != nil {
		return nil, fmt.Errorf("open local file %s: %w", filepath, err)
	}
	defer file.Close()

	stat, err := os.Stat(filepath)
	if err != nil {
		return nil, fmt.Errorf("stat local file %s: %w", filepath, err)
	}

	userFile := files.NewUserFile(user, filepath, stat.Size(), file)

	return NewS3Object(userFile, key)
}

func (s *S3ObjectStore) UploadObjects(ctx context.Context, files []*UserS3Object) error {

	if len(files) == 0 {
		return fmt.Errorf("no objects associated with job")
	}

	for _, file := range files {
		if err := s.UploadObject(ctx, file); err != nil {
			return fmt.Errorf("upload object %s to S3: %w", file.Key, err)
		}
	}

	return nil
}

func (s *S3ObjectStore) UploadObject(ctx context.Context, object *UserS3Object) error {

	if object == nil {
		return fmt.Errorf("no file provided")
	}

	if object.Key == "" {
		return fmt.Errorf("file key is empty")
	}

	if object.File == nil || object.File.Content == nil {
		return fmt.Errorf("file content is empty")
	}

	key := path.Join(s.Prefix, object.Key)

	if err := s.S3Store.Upload(ctx, key, object.File.Content); err != nil {
		return fmt.Errorf("upload file %s to S3: %w", object.Key, err)
	}

	return nil
}

func (s *S3ObjectStore) ObjectReader(ctx context.Context, key string) (io.ReadCloser, error) {
	key = path.Join(s.Prefix, key)
	return s.S3Store.ObjectReader(ctx, key)
}

// Download an object object from S3 to the specified local file path.
func (s *S3ObjectStore) DownloadFile(ctx context.Context,
	key,
	filepath string) (string, error) {

	key = path.Join(s.Prefix, key)

	log.Debug().
		Str("key", key).
		Str("filepath", filepath).
		Msg("Downloading file from S3")

	if _, err := s.S3Store.DownloadFile(ctx, key, filepath); err != nil {
		return "", fmt.Errorf("download file %s from S3: %w", key, err)
	}

	log.Debug().
		Str("key", key).
		Str("filepath", filepath).
		Msg("Downloaded file from S3")

	return filepath, nil
}

// func MakeS3Key(id string, prefix string, user *users.User) string {
// 	return path.Join("users", user.ID, prefix, id)
// }

// Create a new S3 file object that can be uploaded to the S3 file store.
func NewS3Object(file *files.UserFile, key string) (*UserS3Object, error) {
	if file == nil {
		return nil, fmt.Errorf("file is nil")

	}

	id := uuid.NewV7()

	object := UserS3Object{
		ID:        id,
		Key:       key,
		File:      file,
		CreatedAt: time.Now().UTC(),
		UpdatedAt: time.Now().UTC(),
	}

	return &object, nil
}
