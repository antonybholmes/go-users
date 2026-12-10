package files

import (
	"io"
	"uuid"

	sysdb "github.com/antonybholmes/go-sys/db"
	sysfiles "github.com/antonybholmes/go-sys/files"
	"github.com/antonybholmes/go-users"
)

type (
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
		User        *users.User   `json:"user"`
		Filename    string        `json:"filename"`
		Content     io.ReadSeeker `json:"-"`
		ContentType string        `json:"contentType"`
		Size        int64         `json:"bytes"`
	}
)

func NewUserFile(user *users.User, filename string, size int64, content io.ReadSeeker) *UserFile {
	id := uuid.NewV7()

	contentType := sysfiles.DetectContentType(filename)

	userFile := UserFile{
		ID:          id,
		User:        user,
		Filename:    filename,
		Size:        size,
		Content:     content,
		ContentType: contentType,
	}

	return &userFile
}
