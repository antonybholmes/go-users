package client

import (
	"errors"
	"time"

	"github.com/antonybholmes/go-sys/log"

	"github.com/gin-gonic/gin"
	"github.com/oschwald/geoip2-golang/v2"
)

type ()

const (
	TimezoneHeader = "Timezone"
	//TimezoneContextKey = "timezone"
	ClientInfoContextKey = "client"
)

func ClientInfoMiddleware(mmdb string) gin.HandlerFunc {
	return func(c *gin.Context) {

		location, err := parseClientInfo(c, mmdb)

		// We note the location error, but we store
		// what was successfully determined so far
		if err != nil {
			log.Debug().Msgf("location error: %v", err)
		}

		// Store *time.Location in Gin context

		c.Set(ClientInfoContextKey, location)
		c.Next()
	}
}

func parseClientInfo(c *gin.Context, mmdb string) (*ClientInfo, error) {
	clientInfo, err := NewClientInfo(c)

	if err != nil {
		return clientInfo, err
	}

	// first use timezone header
	tzHeader := c.GetHeader(TimezoneHeader)

	if tzHeader != "" {
		tz, err := time.LoadLocation(tzHeader)

		// If heading present, throw error if invalid timezone
		if err == nil {
			clientInfo.Timezone = NewTimezone(tz)
		}
	}

	// now lets use the GeoIP database to fill in location details if available

	db, err := geoip2.Open(mmdb)
	if err != nil {
		return clientInfo, errors.New("no geo ip database found")
	}

	defer db.Close()

	record, err := db.City(clientInfo.ClientIP)
	if err != nil {
		return clientInfo, errors.New("failed to get city record")
	}

	if !record.HasData() {
		return clientInfo, errors.New("no data found for this IP")
	}

	//clientInfo.Country = record.Country.Names.English
	clientInfo.Country = record.Country.ISOCode
	clientInfo.Region = record.Subdivisions[0].ISOCode //.Names.English
	clientInfo.City = record.City.Names.English

	tz, err := ParseTimezone(record.Location.TimeZone)

	// If heading present, throw error if invalid timezone
	if err != nil {
		return clientInfo, errors.New("invalid timezone")
	}

	clientInfo.Timezone = tz

	// For the moment we don't need coordinates
	// if record.Location.HasCoordinates() {
	// 	location.Latitude = *record.Location.Latitude
	// 	location.Longitude = *record.Location.Longitude
	// }

	return clientInfo, nil
}

// GetClientInfo retrieves the client information from the Gin context.
// Returns an error if the client information is not found or invalid.
func GetClientInfo(c *gin.Context) (*ClientInfo, error) {
	clientInfo, exists := c.Get(ClientInfoContextKey)

	if !exists {
		return nil, errors.New("client info not found in context")
	}

	if client, ok := clientInfo.(*ClientInfo); ok {
		return client, nil
	}

	return nil, errors.New("invalid client info in context")
}

// // GetTimezone retrieves the timezone from the Gin context.
// // Returns an error if the timezone is not found or invalid.
// func GetTimezone(c *gin.Context) (*time.Location, error) {
// 	tz, exists := c.Get(TimezoneContextKey)

// 	if !exists {
// 		return nil, errors.New("timezone not found in context")
// 	}

// 	if loc, ok := tz.(*time.Location); ok {
// 		return loc, nil
// 	}

// 	return nil, errors.New("invalid timezone in context")
// }
