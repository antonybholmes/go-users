package db

import (
	"context"
	"fmt"
	"io"
	"time"
	"uuid"

	sysdb "github.com/antonybholmes/go-sys/db"
	sysfiles "github.com/antonybholmes/go-sys/files"
	"github.com/antonybholmes/go-sys/log"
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
	// InsertContentTypeSql = `INSERT INTO files.content_types
	// 	(name)
	// 	VALUES
	// 	(@name)
	// 	ON CONFLICT (name) DO UPDATE SET updated_at = NOW()
	// 	RETURNING id, name, description, created_at, updated_at`

	InsertFileSql = `INSERT INTO files.files 
		(id, user_id, filename, content_type, origin, size_bytes)
		VALUES 
		(@id::uuid, @user_id::uuid, @filename, @content_type, @origin, @size_bytes)
		ON CONFLICT (id) DO NOTHING`

	GetFileByIdSql = `SELECT id, 
		f.user_id, 
		f.filename, 
		f.content_type, 
		f.size_bytes, 
		f.created_at, 
		f.updated_at
		FROM files.files f
		WHERE f.id = @id::uuid`
)

func NewFile(filename string, size int64, content io.ReadSeeker) *files.UserFile {
	id := uuid.NewV7()

	contentType := sysfiles.DetectContentType(filename)

	file := files.UserFile{
		ID: id,
		// Role field removed as S3File does not have it.
		Name:        filename,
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

// func (s *UserFileDBStore) InsertContentType(ctx context.Context, name string) (*files.ContentType, error) {
// 	var contentType *files.ContentType

// 	txRun := sysdb.NewTxRun(s.Pool)

// 	if err := txRun.RunTx(ctx, func(ctx context.Context, tx pgx.Tx) error {
// 		var err error
// 		contentType, err = InsertContentTypeTx(ctx, tx, name)
// 		return err
// 	}); err != nil {
// 		return nil, fmt.Errorf("insert content type: %w", err)
// 	}

// 	return contentType, nil
// }

func (s *UserFileDBStore) GetFile(ctx context.Context, id uuid.UUID) (*files.UserFile, error) {
	var file files.UserFile

	row := s.Pool.QueryRow(ctx, GetFileByIdSql, pgx.NamedArgs{
		"id": id,
	})

	if err := row.Scan(&file.ID,
		&file.User,
		&file.Name,
		&file.ContentType,
		&file.Size,
		&file.CreatedAt,
		&file.UpdatedAt); err != nil {
		return nil, fmt.Errorf("get file: %w", err)
	}

	return &file, nil
}

func (s *UserFileDBStore) InsertFile(ctx context.Context,
	file *files.UserFile,
) error {
	txRun := sysdb.NewTxRun(s.Pool)

	return txRun.RunTx(ctx,
		func(ctx context.Context, tx pgx.Tx) error {
			return InsertFileTx(ctx, tx, file)
		})
}

// Insert a file record within an existing transaction.
func InsertFileTx(ctx context.Context,
	tx pgx.Tx,
	file *files.UserFile) error {

	log.Debug().Any("fileId", file).Msg("Inserting file")

	// contentType, err := InsertContentTypeTx(ctx, tx, file.ContentType)
	// if err != nil {
	// 	return err
	// }

	args := pgx.NamedArgs{
		"id":           file.ID,
		"filename":     file.Name,
		"content_type": file.ContentType,
		"origin":       file.Origin,
		"size_bytes":   file.Size,
		"user_id":      nil,
	}

	// User ids are optional in files
	if file.User != nil {
		args["user_id"] = file.User.ID
	}

	_, err := tx.Exec(ctx, InsertFileSql, args)

	if err != nil {
		return fmt.Errorf("insert file: %w", err)
	}

	return nil
}

// func InsertContentTypeTx(ctx context.Context, tx pgx.Tx, name string) (*files.ContentType, error) {
// 	var contentType files.ContentType

// 	row := tx.QueryRow(ctx, InsertContentTypeSql, pgx.NamedArgs{
// 		"name": name,
// 	})

// 	if err := row.Scan(&contentType.ID,
// 		&contentType.Name,
// 		&contentType.Description,
// 		&contentType.CreatedAt,
// 		&contentType.UpdatedAt); err != nil {
// 		return nil, fmt.Errorf("insert content type: %w", err)
// 	}

// 	return &contentType, nil
// }
