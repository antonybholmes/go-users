package files

import (
	"context"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"time"
	"uuid"

	sysdb "github.com/antonybholmes/go-sys/db"
	"github.com/antonybholmes/go-sys/log"
	"github.com/antonybholmes/go-users"
	"github.com/antonybholmes/go-users/aws"
	webforms "github.com/antonybholmes/go-web/forms"

	awsweb "github.com/antonybholmes/go-web/aws"
)

type (
	FileOrigin string

	ContentType struct {
		sysdb.UUIDEntity
		Name        string `json:"name,omitempty"`
		Description string `json:"description,omitempty"`
	}

	// Represents a user file with its content and metadata.
	// This file can be virtual or stored in s3. It is used
	// to record actions involving files.
	UserFile struct {
		sysdb.UUIDEntity
		User        *users.User       `json:"user,omitempty"`
		Name        string            `json:"filename"`
		Content     io.ReadSeeker     `json:"-"`
		ContentType string            `json:"contentType"`
		Size        int64             `json:"bytes"`
		Origin      FileOrigin        `json:"origin,omitempty"`
		S3Object    *aws.UserS3Object `json:"s3Object,omitempty"`
		err         error
	}

	// Maps user files to their corresponding S3 objects.
	UserFileS3ObjectStore struct {
		S3Store        *awsweb.S3Store
		S3ObjectPrefix string
	}
)

const (
	FileOriginUpload    FileOrigin = "upload"
	FileOriginGenerated FileOrigin = "generated"
	FileOriginTemporary FileOrigin = "temporary"
)

func NewUserFile(filename string) *UserFile {
	id := uuid.NewV7()

	contentType := webforms.ContentTypeFromFilename(filename)

	return &UserFile{
		ID: id,

		Name: filepath.Base(filename),

		ContentType: contentType,
		Origin:      FileOriginUpload,
		CreatedAt:   time.Now().UTC(),
		UpdatedAt:   time.Now().UTC(),
	}
}

// Err returns the current error associated with the UserFile, if any.
// Chainable method to retrieve the error along with the UserFile instance.
func (u *UserFile) Err() (*UserFile, error) {
	return u, u.err
}

func (u *UserFile) SetSize(size int64) *UserFile {
	u.Size = size
	u.UpdatedAt = time.Now().UTC()
	return u
}

func (u *UserFile) SetContent(content io.ReadSeeker) *UserFile {

	if content == nil {
		u.err = fmt.Errorf("content is nil")
		return u
	}

	mime, err := webforms.DetectMIME(content)
	if err != nil {
		u.err = fmt.Errorf("detect MIME type: %w", err)
		return u
	}

	// Get size without altering the read position of the content.
	size, err := content.Seek(0, io.SeekEnd)
	if err != nil {
		u.err = fmt.Errorf("get content size: %w", err)
		return u
	}
	_, err = content.Seek(0, io.SeekStart)
	if err != nil {
		u.err = fmt.Errorf("reset content position: %w", err)
		return u
	}
	u.Size = size

	contentType := mime.String()

	u.Content = content
	u.ContentType = contentType
	u.UpdatedAt = time.Now().UTC()

	return u
}

func NewUserFileFromLocal(p string) *UserFile {

	file, err := os.Open(p)
	if err != nil {
		return &UserFile{err: fmt.Errorf("open local file %s: %w", p, err)}
	}
	defer file.Close()

	stat, err := os.Stat(p)
	if err != nil {
		return &UserFile{err: fmt.Errorf("stat local file %s: %w", p, err)}
	}

	mime, err := webforms.DetectMIME(file)
	if err != nil {
		return &UserFile{err: fmt.Errorf("detect MIME type: %w", err)}
	}

	contentType := mime.String()

	// Local files are generated files since they are created by the job processor
	userFile := &UserFile{
		Name:        filepath.Base(p),
		Size:        stat.Size(),
		ContentType: contentType,
		CreatedAt:   time.Now().UTC(),
		UpdatedAt:   time.Now().UTC(),
	}
	userFile.SetOrigin(FileOriginGenerated)

	return userFile
}

func (u *UserFile) SetOrigin(origin FileOrigin) *UserFile {
	u.Origin = origin
	u.UpdatedAt = time.Now().UTC()
	return u
}

func (u *UserFile) SetS3Object(s3Object *aws.UserS3Object) *UserFile {
	u.S3Object = s3Object
	u.UpdatedAt = time.Now().UTC()
	return u
}

func (u *UserFile) SetUser(user *users.User) *UserFile {
	u.User = user
	u.UpdatedAt = time.Now().UTC()
	return u
}

// func NewUserFileFromReader(user *users.User,
// 	filename string,
// 	size int64,
// 	origin FileOrigin,
// 	s3Object *aws.UserS3Object,
// 	content io.ReadSeeker) (*UserFile, error) {
// 	if content == nil {
// 		return nil, fmt.Errorf("content is nil")
// 	}

// 	id := uuid.NewV7()

// 	var err error
// 	mime, err := webforms.DetectMIME(content)
// 	if err != nil {
// 		return nil, fmt.Errorf("detect MIME type: %w", err)
// 	}

// 	contentType := mime.String()

// 	userFile := UserFile{
// 		ID:          id,
// 		User:        user,
// 		Name:        filename,
// 		Size:        size,
// 		Content:     content,
// 		ContentType: contentType,
// 		Origin:      origin,
// 		S3Object:    s3Object,
// 	}

// 	return &userFile, nil
// }

// func NewUserTempFileFromReader(
// 	filename string,
// 	size int64,
// 	content io.ReadSeeker) (*UserFile, error) {
// 	if content == nil {
// 		return nil, fmt.Errorf("content is nil")
// 	}

// 	id := uuid.NewV7()

// 	contentType := webforms.ContentTypeText

// 	var err error
// 	mime, err := webforms.DetectMIME(content)
// 	if err != nil {
// 		return nil, fmt.Errorf("detect MIME type: %w", err)
// 	}
// 	contentType = mime.String()

// 	userFile := UserFile{
// 		ID:          id,
// 		Name:        filename,
// 		Size:        size,
// 		Content:     content,
// 		ContentType: contentType,
// 		Origin:      FileOriginUpload,
// 		CreatedAt:   time.Now().UTC(),
// 		UpdatedAt:   time.Now().UTC(),
// 	}

// 	return &userFile, nil
// }

// func NewUserFileFromLocal(user *users.User,
// 	filepath string,
// 	s3Object *aws.UserS3Object) (*UserFile, error) {
// 	file, err := os.Open(filepath)
// 	if err != nil {
// 		return nil, fmt.Errorf("open local file %s: %w", filepath, err)
// 	}
// 	defer file.Close()

// 	stat, err := os.Stat(filepath)
// 	if err != nil {
// 		return nil, fmt.Errorf("stat local file %s: %w", filepath, err)
// 	}

// 	// Local files are generated files since they are created by the job processor
// 	return NewUserFileFromReader(user, path.Base(filepath), stat.Size(), FileOriginGenerated, s3Object, file)
// }

// func NewUserFile(user *users.User,
// 	filename string,
// 	contentType string,
// 	size int64,
// 	origin FileOrigin,
// 	s3Object *aws.UserS3Object) (*UserFile, error) {

// 	id := uuid.NewV7()

// 	userFile := UserFile{
// 		ID:          id,
// 		User:        user,
// 		Name:        filename,
// 		Size:        size,
// 		ContentType: contentType,
// 		Origin:      origin,
// 		S3Object:    s3Object,
// 	}

// 	return &userFile, nil
// }

// // For in memory temp files without an associated user or S3 object.
// func NewUserTempFile(
// 	filename string,
// 	contentType string) (*UserFile, error) {

// 	id := uuid.NewV7()

// 	userFile := UserFile{
// 		ID:          id,
// 		Name:        filename,
// 		ContentType: contentType,
// 		Origin:      FileOriginTemporary,
// 	}

// 	return &userFile, nil
// }

func NewUserFileS3ObjectStore(s3Store *awsweb.S3Store, s3ObjectPrefix string) *UserFileS3ObjectStore {
	return &UserFileS3ObjectStore{
		S3Store:        s3Store,
		S3ObjectPrefix: awsweb.FormatPrefix(s3ObjectPrefix),
	}
}

// NewS3ObjectFromLocal creates a new S3 file object from a local file path.
// It opens the file, retrieves its size, and prepares it for upload.
func (s *UserFileS3ObjectStore) NewS3ObjectFromLocal(user *users.User, key, filepath string) (*UserFile, error) {
	s3Object, err := aws.NewS3Object(key)
	if err != nil {
		return nil, fmt.Errorf("create S3 object: %w", err)
	}

	userFile, err := NewUserFileFromLocal(filepath).SetS3Object(s3Object).SetUser(user).Err()
	if err != nil {
		return nil, fmt.Errorf("create user file: %w", err)
	}

	return userFile, nil
}

func (s *UserFileS3ObjectStore) UploadObjects(ctx context.Context, files []*UserFile) error {

	if len(files) == 0 {
		return fmt.Errorf("no objects associated with job")
	}

	for _, file := range files {
		if err := s.UploadObject(ctx, file); err != nil {
			return fmt.Errorf("upload object %s to S3: %w", file.S3Object.Key, err)
		}
	}

	return nil
}

func (s *UserFileS3ObjectStore) UploadObject(ctx context.Context, file *UserFile) error {

	if err := CheckFileS3Object(file); err != nil {
		return fmt.Errorf("invalid job file: %w", err)
	}

	key := path.Join(s.S3ObjectPrefix, file.S3Object.Key)

	if err := s.S3Store.Upload(ctx, key, file.Content); err != nil {
		return fmt.Errorf("upload file %s to S3: %w", file.S3Object.Key, err)
	}

	return nil
}

func (s *UserFileS3ObjectStore) ObjectReader(ctx context.Context, key string) (io.ReadCloser, error) {
	key = path.Join(s.S3ObjectPrefix, key)
	return s.S3Store.ObjectReader(ctx, key)
}

// Download an object object from S3 to the specified local file path.
func (s *UserFileS3ObjectStore) DownloadFile(ctx context.Context,
	key,
	filepath string) (string, error) {

	key = path.Join(s.S3ObjectPrefix, key)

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

func CheckFileS3Object(file *UserFile) error {
	if file == nil {
		return fmt.Errorf("no job file provided")
	}

	if file.S3Object == nil {
		return fmt.Errorf("no S3 object associated with job file")
	}
	if file.S3Object.Key == "" {
		return fmt.Errorf("file key is empty")
	}

	return nil
}
