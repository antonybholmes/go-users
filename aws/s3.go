package aws

import (
	"context"
	"fmt"
	"io"
	"os"
	"path"
	"time"
	"uuid"

	sysfiles "github.com/antonybholmes/go-sys/files"
	"github.com/antonybholmes/go-users"
	"github.com/antonybholmes/go-web/aws"
)

type (
	S3FileStore struct {
		s3Store *aws.S3Store
		prefix  string
	}

	S3Object struct {
		User      *users.User   `json:"user,omitempty"`
		CreatedAt time.Time     `json:"createdAt"`
		UpdatedAt time.Time     `json:"updatedAt"`
		Content   io.ReadSeeker `json:"-"`
		ID        string        `json:"id"`
		// Keys are stripped from public job representations.
		ObjectKey   string `json:"objectKey,omitempty"`
		Filename    string `json:"filename"`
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

func NewS3FileStore(s3Store *aws.S3Store, prefix string) *S3FileStore {
	return &S3FileStore{
		s3Store: s3Store,
		prefix:  aws.FormatPrefix(prefix),
	}
}

// NewFileFromLocal creates a new S3 file object from a local file path.
// It opens the file, retrieves its size, and prepares it for upload.
func (s *S3FileStore) NewFileFromLocal(filepath string, user *users.User) (*S3Object, error) {
	file, err := os.Open(filepath)
	if err != nil {
		return nil, fmt.Errorf("open local file %s: %w", filepath, err)
	}
	defer file.Close()

	stat, err := os.Stat(filepath)
	if err != nil {
		return nil, fmt.Errorf("stat local file %s: %w", filepath, err)
	}

	return s.NewFile(filepath, user, stat.Size(), file), nil
}

// Create a new S3 file object that can be uploaded to the S3 file store.
func (s *S3FileStore) NewFile(filename string, user *users.User, size int64, content io.ReadSeeker) *S3Object {
	id := uuid.NewV7().String()

	contentType := sysfiles.DetectContentType(filename)

	file := S3Object{
		User: user,
		ID:   id,
		// Role field removed as S3File does not have it.
		ObjectKey:   MakeS3FileKey(id, s.prefix, user),
		Filename:    path.Base(filename),
		ContentType: contentType,
		Size:        size,
		CreatedAt:   time.Now().UTC(),
		UpdatedAt:   time.Now().UTC(),
		Content:     content,
	}

	return &file
}

func (s *S3FileStore) UploadFiles(ctx context.Context, files []*S3Object) error {

	if len(files) == 0 {
		return fmt.Errorf("no files associated with job")
	}

	for _, file := range files {
		if err := s.UploadFile(ctx, file); err != nil {
			return fmt.Errorf("upload file %s to S3: %w", file.ObjectKey, err)
		}
	}

	return nil
}

func (s *S3FileStore) UploadFile(ctx context.Context, file *S3Object) error {

	if file == nil {
		return fmt.Errorf("no file provided")
	}

	if file.ObjectKey == "" {
		return fmt.Errorf("file key is empty")
	}

	if file.Content == nil {
		return fmt.Errorf("file content is empty")
	}

	key := path.Join(s.prefix, file.ObjectKey)

	if err := s.s3Store.Upload(ctx, key, file.Content); err != nil {
		return fmt.Errorf("upload file %s to S3: %w", file.ObjectKey, err)
	}

	return nil
}

func MakeS3FileKey(id string, prefix string, user *users.User) string {
	return path.Join("users", user.ID, prefix, id)
}
