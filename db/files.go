package aws

import (
	"context"
	"fmt"
	"io"
	"time"
	"uuid"

	sysdb "github.com/antonybholmes/go-sys/db"
	sysfiles "github.com/antonybholmes/go-sys/files"
	"github.com/antonybholmes/go-users"
	"github.com/antonybholmes/go-users/files"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

type (
	UserFileDBStore struct {
		Pool *pgxpool.Pool
	}
)

const (
	InsertContentTypeSql = `INSERT INTO files.content_types 
		(name, description)
		VALUES 
		(@name, @description)
		ON CONFLICT (name) DO UPDATE SET updated_at = NOW()
		RETURNING id, name, description, content_type, created_at, updated_at`

	InsertFileSql = `INSERT INTO files.files 
		(id, user_id, filename, content_type_id, size_bytes)
		VALUES 
		(@id::uuid, @user_id::uuid, @filename, @content_type_id::uuid, @size_bytes)
		ON CONFLICT (id) DO NOTHING`

	GetFileByIdSql = `SELECT id, 
		user_id, 
		filename, 
		fc.name as content_type, 
		size_bytes, 
		created_at, 
		updated_at
		FROM files.files
		JOIN files.content_types fc ON files.files.content_type_id = fc.id
		WHERE files.files.id = @id::uuid`
)

func NewFile(filename string, size int64, content io.ReadSeeker) *files.UserFile {
	id := uuid.NewV7()

	contentType := sysfiles.DetectContentType(filename)

	file := files.UserFile{
		ID: id,
		// Role field removed as S3File does not have it.
		Filename:    filename,
		ContentType: contentType,
		Size:        size,
		CreatedAt:   time.Now().UTC(),
		UpdatedAt:   time.Now().UTC(),
		Content:     content,
	}

	return &file
}

// Handles creating db entries from s3 objects
func NewUserFileDBStore(pool *pgxpool.Pool) *UserFileDBStore {
	return &UserFileDBStore{
		Pool: pool,
	}
}

func (s *UserFileDBStore) InsertContentType(ctx context.Context, name string) (*files.ContentType, error) {
	var contentType *files.ContentType

	txRun := sysdb.NewTxRun(s.Pool)

	if err := txRun.RunTx(ctx, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		contentType, err = InsertContentTypeTx(ctx, tx, name)
		return err
	}); err != nil {
		return nil, fmt.Errorf("insert content type: %w", err)
	}

	return contentType, nil
}

func (s *UserFileDBStore) GetFile(ctx context.Context, id uuid.UUID) (*files.UserFile, error) {
	var file files.UserFile

	row := s.Pool.QueryRow(ctx, GetFileByIdSql, pgx.NamedArgs{
		"id": id,
	})

	if err := row.Scan(&file.ID,
		&file.User,
		&file.Filename,
		&file.ContentType,
		&file.Size,
		&file.CreatedAt,
		&file.UpdatedAt); err != nil {
		return nil, fmt.Errorf("get file: %w", err)
	}

	return &file, nil
}

func (s *UserFileDBStore) InsertFile(ctx context.Context,

	file *files.UserFile, user *users.User) error {
	txRun := sysdb.NewTxRun(s.Pool)

	return txRun.RunTx(ctx,
		func(ctx context.Context, tx pgx.Tx) error {
			return InsertFileTx(ctx, tx, file, user)
		})
}

// Insert a file record within an existing transaction.
func InsertFileTx(ctx context.Context,
	tx pgx.Tx,
	file *files.UserFile,
	user *users.User) error {

	contentType, err := InsertContentTypeTx(ctx, tx, file.ContentType)
	if err != nil {
		return err
	}

	args := pgx.NamedArgs{
		"id":              file.ID,
		"user_id":         user.ID,
		"filename":        file.Filename,
		"content_type_id": contentType.ID,
		"size_bytes":      file.Size,
	}

	_, err = tx.Exec(ctx, InsertFileSql, args)

	if err != nil {
		return fmt.Errorf("insert file: %w", err)
	}

	return nil
}

func InsertContentTypeTx(ctx context.Context, tx pgx.Tx, name string) (*files.ContentType, error) {
	var contentType files.ContentType

	row := tx.QueryRow(ctx, InsertContentTypeSql, pgx.NamedArgs{
		"name": name,
	})

	if err := row.Scan(&contentType.ID,
		&contentType.Name,
		&contentType.Description,
		&contentType.CreatedAt,
		&contentType.UpdatedAt); err != nil {
		return nil, fmt.Errorf("insert content type: %w", err)
	}

	return &contentType, nil
}
