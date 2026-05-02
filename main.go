package main

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	zl "github.com/rs/zerolog/log"
)

// forwardURL is the work-book base URL for GPS push endpoints.
// Set via FORWARD_URL env var (e.g. http://localhost:8011).
var forwardURL string

// --- GT06 protocol constants ---

const (
	gt06Start  byte = 0x78
	gt06Start2 byte = 0x78
	gt06Stop   byte = 0x0D
	gt06Stop2  byte = 0x0A

	protoLogin    byte = 0x01
	protoLocation byte = 0x12
	protoStatus   byte = 0x13
	protoHeartbeat byte = 0x23 // GT06 heartbeat/alarm
)

type Server struct {
	listenAddr string
	ln         net.Listener
	quitch     chan struct{}
}

func NewServer(listenAddr string) *Server {
	return &Server{
		listenAddr: listenAddr,
		quitch:     make(chan struct{}),
	}
}

func (s *Server) Start() error {
	ln, err := net.Listen("tcp", s.listenAddr)
	if err != nil {
		return err
	}
	defer ln.Close()
	s.ln = ln

	zl.Info().Str("addr", s.listenAddr).Str("forward", forwardURL).Msg("server started")

	go s.acceptLoop()

	<-s.quitch
	return nil
}

func (s *Server) acceptLoop() {
	for {
		conn, err := s.ln.Accept()
		if err != nil {
			zl.Error().Err(err).Msg("accept error")
			continue
		}
		zl.Info().Str("addr", conn.RemoteAddr().String()).Msg("new connection")
		go s.handleConn(conn)
	}
}

// handleConn manages a single GPS device connection.
// GT06 devices send a login packet first (with IMEI), then periodic location packets.
func (s *Server) handleConn(conn net.Conn) {
	defer conn.Close()

	var imei string
	buf := make([]byte, 4096)

	for {
		conn.SetReadDeadline(time.Now().Add(5 * time.Minute))
		n, err := conn.Read(buf)
		if err != nil {
			zl.Debug().Err(err).Str("imei", imei).Msg("connection closed")
			return
		}

		data := buf[:n]
		zl.Debug().Str("hex", hex.EncodeToString(data)).Str("imei", imei).Msg("raw packet")

		// Process all GT06 packets in the buffer (may contain multiple).
		for len(data) >= 5 {
			// GT06 packet: 0x78 0x78 <len> <proto> ... <serial> <checksum> 0x0D 0x0A
			if data[0] != gt06Start || data[1] != gt06Start2 {
				// Try to find next packet start.
				idx := bytes.Index(data[1:], []byte{gt06Start, gt06Start2})
				if idx < 0 {
					break
				}
				data = data[idx+1:]
				continue
			}

			pktLen := int(data[2])
			totalLen := 2 + 1 + pktLen + 2 // start(2) + lenByte(1) + content(pktLen) + stop(2)
			if len(data) < totalLen {
				break // incomplete packet
			}

			proto := data[3]
			content := data[4 : 3+pktLen-2] // exclude serial(2) at end of pktLen
			serial := data[3+pktLen-2 : 3+pktLen]

			switch proto {
			case protoLogin:
				imei = parseIMEI(content)
				zl.Info().Str("imei", imei).Msg("device login")
				// Send login ACK.
				conn.Write(buildAck(proto, serial))
				// Forward heartbeat to register device.
				forwardHeartbeat(imei, true, 0, 0)

			case protoLocation:
				loc := parseLocation(content)
				if loc != nil && imei != "" {
					zl.Info().
						Str("imei", imei).
						Float64("lat", loc.Lat).Float64("lng", loc.Lng).
						Float64("speed", loc.Speed).Float64("course", loc.Course).
						Msg("location")
					forwardLocation(imei, loc)
				}
				conn.Write(buildAck(proto, serial))

			case protoHeartbeat, protoStatus:
				// Parse status/heartbeat info if available.
				var battery, gsm int
				var gpsFixed bool
				if len(content) >= 5 {
					// Status info byte layout varies; extract what we can.
					termInfo := content[0]
					gpsFixed = termInfo&0x02 != 0
					voltage := int(content[1])
					gsm = int(content[2])
					// Rough battery % from voltage byte (GT06: 0=0%, 6=100%).
					battery = voltage * 100 / 6
					if battery > 100 {
						battery = 100
					}
				}
				if imei != "" {
					forwardHeartbeat(imei, gpsFixed, battery, gsm)
				}
				conn.Write(buildAck(proto, serial))

			default:
				// Unknown protocol — ACK and skip.
				conn.Write(buildAck(proto, serial))
			}

			data = data[totalLen:]
		}
	}
}

// --- GT06 parsing helpers ---

// parseIMEI extracts the IMEI from a login packet payload (8 bytes BCD-encoded).
func parseIMEI(data []byte) string {
	if len(data) < 8 {
		return ""
	}
	return hex.EncodeToString(data[:8])
}

// Location holds a parsed GPS position.
type Location struct {
	Lat    float64
	Lng    float64
	Speed  float64
	Course float64
	Time   time.Time
}

// parseLocation extracts lat/lng/speed/course from a GT06 location packet.
// GT06 location content layout (after protocol byte):
//   [0-5]   datetime: YY MM DD HH MM SS
//   [6]     satellites (upper nibble = GPS sats count)
//   [7-10]  latitude (uint32, unit = 1/30000 minute)
//   [11-14] longitude (uint32, unit = 1/30000 minute)
//   [15]    speed (km/h)
//   [16-17] course + flags (bit15=realtime, bit14=GPS positioned, bit13=0=E/1=W, bit12=0=N/1=S, bit0-9=course)
func parseLocation(data []byte) *Location {
	if len(data) < 12 {
		return nil
	}

	// Date/time.
	year := 2000 + int(data[0])
	month := int(data[1])
	day := int(data[2])
	hour := int(data[3])
	min := int(data[4])
	sec := int(data[5])
	t := time.Date(year, time.Month(month), day, hour, min, sec, 0, time.UTC)

	// Latitude: 4 bytes, unit = 1/30000 minute.
	latRaw := binary.BigEndian.Uint32(data[7:11])
	lat := float64(latRaw) / 30000.0 / 60.0

	// Longitude: 4 bytes.
	lngRaw := binary.BigEndian.Uint32(data[11:15])
	lng := float64(lngRaw) / 30000.0 / 60.0

	speed := float64(data[15])

	courseFlags := binary.BigEndian.Uint16(data[16:18])
	course := float64(courseFlags & 0x03FF)

	// South/West flags.
	if courseFlags&0x1000 != 0 { // bit 12 = South
		lat = -lat
	}
	if courseFlags&0x2000 != 0 { // bit 13 = West
		lng = -lng
	}

	// Sanity check.
	if math.Abs(lat) > 90 || math.Abs(lng) > 180 {
		return nil
	}

	return &Location{
		Lat:    lat,
		Lng:    lng,
		Speed:  speed,
		Course: course,
		Time:   t,
	}
}

// buildAck constructs a GT06 server acknowledgement packet.
func buildAck(proto byte, serial []byte) []byte {
	// ACK: 78 78 05 <proto> <serial:2> <crc:2> 0D 0A
	pkt := []byte{0x78, 0x78, 0x05, proto}
	pkt = append(pkt, serial...)
	crc := crc16(pkt[2:])
	pkt = append(pkt, byte(crc>>8), byte(crc&0xFF))
	pkt = append(pkt, 0x0D, 0x0A)
	return pkt
}

// crc16 computes the CRC-ITU (X.25) checksum used by GT06.
func crc16(data []byte) uint16 {
	crc := uint16(0xFFFF)
	for _, b := range data {
		crc ^= uint16(b)
		for i := 0; i < 8; i++ {
			if crc&1 != 0 {
				crc = (crc >> 1) ^ 0x8408
			} else {
				crc >>= 1
			}
		}
	}
	return crc ^ 0xFFFF
}

// --- HTTP forwarding ---

var httpClient = &http.Client{Timeout: 10 * time.Second}

func forwardLocation(imei string, loc *Location) {
	if forwardURL == "" {
		return
	}

	body, _ := json.Marshal(map[string]any{
		"lat":        loc.Lat,
		"lng":        loc.Lng,
		"speed_kph":  loc.Speed,
		"course_deg": loc.Course,
	})

	url := fmt.Sprintf("%s/gps/%s/location", forwardURL, imei)
	resp, err := httpClient.Post(url, "application/json", bytes.NewReader(body))
	if err != nil {
		zl.Warn().Err(err).Str("imei", imei).Msg("forward location failed")
		return
	}
	resp.Body.Close()
	if resp.StatusCode >= 300 {
		zl.Warn().Int("status", resp.StatusCode).Str("imei", imei).Msg("forward location rejected")
	}
}

func forwardHeartbeat(imei string, gpsFixed bool, battery, gsm int) {
	if forwardURL == "" {
		return
	}

	body, _ := json.Marshal(map[string]any{
		"gps_fixed":    gpsFixed,
		"power_level":  battery,
		"gsm_strength": gsm,
	})

	url := fmt.Sprintf("%s/gps/%s/heartbeat", forwardURL, imei)
	resp, err := httpClient.Post(url, "application/json", bytes.NewReader(body))
	if err != nil {
		zl.Warn().Err(err).Str("imei", imei).Msg("forward heartbeat failed")
		return
	}
	resp.Body.Close()
}

func main() {
	forwardURL = strings.TrimRight(os.Getenv("FORWARD_URL"), "/")
	if forwardURL == "" {
		forwardURL = "http://localhost:8011"
	}

	port := os.Getenv("PORT")
	if port == "" {
		port = "3000"
	}

	server := NewServer(":" + port)
	if err := server.Start(); err != nil {
		zl.Fatal().Err(err).Msg("server failed")
	}
}
