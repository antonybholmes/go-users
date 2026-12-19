package client

import (
	"fmt"
	"time"

	"github.com/jackc/pgx/v5/pgtype"
)

type (
	// A wrapper around time.Location to represent a timezone.
	Timezone struct {
		*time.Location
	}

	Location struct {
		Timezone *Timezone `json:"timezone,omitempty"`
		Country  string    `json:"country,omitempty"`
		//ISOCode   string    `json:"iso_code"`
		Region    string  `json:"region,omitempty"`
		City      string  `json:"city,omitempty"`
		Latitude  float64 `json:"latitude,omitempty"`
		Longitude float64 `json:"longitude,omitempty"`
	}
)

// NewTimezone creates a new Timezone instance from a time.Location.
func ParseTimezone(name string) (*Timezone, error) {
	loc, err := time.LoadLocation(name)
	if err != nil {
		return nil, err
	}
	return &Timezone{Location: loc}, nil
}

func UTCTimezone() *Timezone {
	return NewTimezone(time.UTC)
}

func NoTimezone() *Timezone {
	return NewTimezone(nil)
}

func NewTimezone(loc *time.Location) *Timezone {
	return &Timezone{Location: loc}
}

func (tz *Timezone) Copy() *Timezone {
	if tz == nil {
		return nil
	}
	c := *tz
	return &c
}

func (tz *Timezone) String() string {
	if tz.Location == nil {
		return ""
	}
	return tz.Location.String()
}

func (tz *Timezone) MarshalText() ([]byte, error) {
	if tz.Location == nil {
		return []byte(""), nil
	}
	return []byte(tz.Location.String()), nil
}

func (tz *Timezone) UnmarshalText(text []byte) error {
	loc, err := time.LoadLocation(string(text))
	if err != nil {
		return err
	}
	tz.Location = loc
	return nil
}

// func (tz Timezone) Value() (driver.Value, error) {
// 	if tz.Location == nil {
// 		return "", nil
// 	}
// 	return tz.Location.String(), nil
// }

// func (tz *Timezone) Scan(value any) error {
// 	// We allow nil values to represent no timezone.
// 	if value == nil {
// 		//tz.Location = time.UTC
// 		return nil
// 	}
// 	s, ok := value.(string)
// 	if !ok {
// 		return fmt.Errorf("expected string for Timezone, got %T", value)
// 	}
// 	loc, err := time.LoadLocation(s)
// 	if err != nil {
// 		return err
// 	}
// 	tz.Location = loc
// 	return nil
// }

func (tz *Timezone) TextValue() (pgtype.Text, error) {
	if tz == nil || tz.Location == nil {
		return pgtype.Text{Valid: false}, nil // Stores SQL NULL
	}
	return pgtype.Text{
		String: tz.Location.String(),
		Valid:  true,
	}, nil
}

func (tz *Timezone) ScanText(v pgtype.Text) error {
	if !v.Valid || v.String == "" {
		tz.Location = nil
		return nil
	}

	loc, err := time.LoadLocation(v.String)
	if err != nil {
		return fmt.Errorf("invalid timezone in db: %w", err)
	}
	tz.Location = loc
	return nil
}

func (l *Location) Copy() *Location {
	if l == nil {
		return nil
	}
	c := *l
	c.Timezone = l.Timezone.Copy()
	return &c
}
