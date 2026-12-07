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
	sysfiles "github.com/antonybholmes/go-sys/files"
	"github.com/antonybholmes/go-sys/log"
	"github.com/antonybholmes/go-users"
	"github.com/antonybholmes/go-web/aws"
)

type (
	S3ObjectStore struct {
		S3Store *aws.S3Store
		Prefix  string
	}

	S3Object struct {
		sysdb.UUIDEntity
		User    *users.User   `json:"user,omitempty"`
		Content io.ReadSeeker `json:"-"`
		// Keys are stripped from public job representations.
		Key         string `json:"key,omitempty"`
		ContentType string `json:"contentType"`
		Size        int64  `json:"bytes"`
	}

	/* // A user attached to an object in the S3 file store.
	ObjectUser struct {
		// Unique identifier for the user.
		ID string `json:"id"`
		// Email address of the user.
		Email string `json:"email"`
		// Name of the user. If not provided, email will be used as the display name.
		Name string `json:"name,omitempty"`
	} */
)

func NewS3ObjectStore(s3Store *aws.S3Store, prefix string) *S3ObjectStore {
	return &S3ObjectStore{
		S3Store: s3Store,
		Prefix:  aws.FormatPrefix(prefix),
	}
}

// NewS3ObjectFromLocal creates a new S3 file object from a local file path.
// It opens the file, retrieves its size, and prepares it for upload.
func (s *S3ObjectStore) NewS3ObjectFromLocal(key, filepath string, user *users.User) (*S3Object, error) {
	file, err := os.Open(filepath)
	if err != nil {
		return nil, fmt.Errorf("open local file %s: %w", filepath, err)
	}
	defer file.Close()

	stat, err := os.Stat(filepath)
	if err != nil {
		return nil, fmt.Errorf("stat local file %s: %w", filepath, err)
	}

	return NewS3Object(key, filepath, user, stat.Size(), file), nil
}

func (s *S3ObjectStore) UploadObjects(ctx context.Context, files []*S3Object) error {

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

func (s *S3ObjectStore) UploadObject(ctx context.Context, object *S3Object) error {

	if object == nil {
		return fmt.Errorf("no file provided")
	}

	if object.Key == "" {
		return fmt.Errorf("file key is empty")
	}

	if object.Content == nil {
		return fmt.Errorf("file content is empty")
	}

	key := path.Join(s.Prefix, object.Key)

	if err := s.S3Store.Upload(ctx, key, object.Content); err != nil {
		return fmt.Errorf("upload file %s to S3: %w", object.Key, err)
	}

	return nil
}

func (s *S3ObjectStore) ObjectReader(ctx context.Context, object *S3Object) (io.ReadCloser, error) {
	key := path.Join(s.Prefix, object.Key)
	return s.S3Store.ObjectReader(ctx, key)
}

// Download an object object from S3 to the specified local file path.
func (s *S3ObjectStore) DownloadFile(ctx context.Context,
	object *S3Object,
	filepath string) (string, error) {

	key := path.Join(s.Prefix, object.Key)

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
func NewS3Object(key, filename string, user *users.User, size int64, content io.ReadSeeker) *S3Object {
	id := uuid.NewV7().String()

	contentType := sysfiles.DetectContentType(filename)

	file := S3Object{
		User: user,
		ID:   id,
		// Role field removed as S3File does not have it.
		Key:         key,
		Name:        path.Base(filename),
		ContentType: contentType,
		Size:        size,
		CreatedAt:   time.Now().UTC(),
		UpdatedAt:   time.Now().UTC(),
		Content:     content,
	}

	return &file
}
