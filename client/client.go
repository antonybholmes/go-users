package client

import (
	"net/netip"

	"uuid"

	sysdb "github.com/antonybholmes/go-sys/db"
	"github.com/gin-gonic/gin"
)

type (
	ClientInfo struct {
		ClientIP  netip.Addr `json:"ip,omitzero"`
		UserAgent string     `json:"agent,omitempty"`
		sysdb.UUIDEntity
		Location
	}

	InfoResp struct {
		*ClientInfo
		Arch string `json:"arch"`
	}
)

func NewClientInfo(c *gin.Context) (*ClientInfo, error) {
	client := &ClientInfo{
		ID:        uuid.NewV7(),
		Timezone:  NoTimezone(),
		ClientIP:  netip.IPv4Unspecified(),
		UserAgent: c.Request.UserAgent(),
	}

	ip, err := GetRealClientIP(c)
	if err != nil {
		return client, err
	}

	client.ClientIP = ip

	return client, nil
}

func (ci *ClientInfo) Copy() *ClientInfo {
	if ci == nil {
		return nil
	}

	copy := *ci
	copy.Timezone = ci.Timezone.Copy()
	return &copy
}
