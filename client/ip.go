package client

import (
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/antonybholmes/go-sys/log"
	"github.com/gin-gonic/gin"
)

const (
	DebugIPHeader = "X-Debug-IP"
	IPifyURL      = "https://api.ipify.org"
)

var (
	cachedDevIP netip.Addr
	devIPOnce   sync.Once
)

func GetRealClientIP(c *gin.Context) (netip.Addr, error) {
	ipStr := c.ClientIP()
	addr, err := netip.ParseAddr(ipStr)

	if err != nil {
		return netip.IPv4Unspecified(), fmt.Errorf("invalid IP address: %v", err)
	}

	log.Debug().Msgf("parsed client IP: %v, is loopback: %v, is private: %v", addr, addr.IsLoopback(), addr.IsPrivate())

	// Only substitute in dev mode when the request comes from localhost/private LAN
	if !strings.HasPrefix(os.Getenv("APP_ENV"), "prod") && (addr.IsLoopback() || addr.IsPrivate()) {
		// Allow manual override via header for testing different countries/regions
		if debugIP := c.GetHeader(DebugIPHeader); debugIP != "" {
			addr, err := netip.ParseAddr(debugIP)
			if err != nil {
				return netip.IPv4Unspecified(), fmt.Errorf("invalid debug IP address: %v", err)
			}
			return addr, nil
		}

		log.Debug().Msgf("substituting dev IP for local/private request")

		// Otherwise auto-fetch your ISP's public IP once and cache it
		devIPOnce.Do(func() {
			client := &http.Client{Timeout: 2 * time.Second}
			resp, err := client.Get(IPifyURL)
			if err == nil {
				defer resp.Body.Close()
				if body, err := io.ReadAll(resp.Body); err == nil {
					if ip, err := netip.ParseAddr(strings.TrimSpace(string(body))); err == nil {
						cachedDevIP = ip
					}
				}
			}
		})

		if cachedDevIP.IsValid() {
			return cachedDevIP, nil
		}
	}

	return addr, nil
}
