package aws

import (
	"time"
	"uuid"

	sysdb "github.com/antonybholmes/go-sys/db"
	awsweb "github.com/antonybholmes/go-web/aws"
)

type (
	UserS3Bucket struct {
		sysdb.UUIDEntity
		awsweb.S3Bucket
		// Shadows UUIDEntity.Name and exposes the bucket name in JSON.
		Name string `db:"name" json:"name"`
	}

	UserS3Object struct {
		sysdb.UUIDEntity
		Bucket *UserS3Bucket `json:"bucket,omitempty"`
		Key    string        `json:"key,omitempty"`
	}
)

// func NewUserS3Bucket(id uuid.UUID, bucket *awsweb.S3Bucket) (*UserS3Bucket, error) {
// 	if bucket == nil {
// 		return nil, fmt.Errorf("bucket is nil")
// 	}

// 	userBucket := UserS3Bucket{
// 		ID:        id,
// 		CreatedAt: time.Now().UTC(),
// 		UpdatedAt: time.Now().UTC(),

// 		Name:        bucket.Name,
// 		DisplayName: bucket.DisplayName,
// 		Region:      bucket.Region,
// 	}

// 	return &userBucket, nil
// }

// Create a new S3 file object that can be uploaded to the S3 file store.
func NewS3Object(key string) (*UserS3Object, error) {

	id := uuid.NewV7()

	object := UserS3Object{
		ID:  id,
		Key: key,

		CreatedAt: time.Now().UTC(),
		UpdatedAt: time.Now().UTC(),
	}

	return &object, nil
}
