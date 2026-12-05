package profilefeed

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	ssp "github.com/bsv8/SatSubscriptionProtocol/client"
	sspprotocol "github.com/bsv8/SatSubscriptionProtocol/protocol"
	"github.com/bsv8/SatSubscriptionProtocol/wire"
	"github.com/bsv8/bitcoin-libp2p/golibp2p"
	"github.com/bsv8/bitcoin-libp2p/signer"
	"github.com/bsv8/bitcoin-libp2p/streamio"
	libp2p "github.com/libp2p/go-libp2p"
	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/p2p/transport/websocket"
	ma "github.com/multiformats/go-multiaddr"
)

const ProtocolID = "/ssp/1.0.0"

type Stream struct {
	host   host.Host
	conn   network.Stream
	frames *streamio.UvarintFramer
}

func Dial(ctx context.Context, gateway string, key signer.Signer) (*Stream, error) {
	address, err := ma.NewMultiaddr(gateway)
	if err != nil {
		return nil, err
	}
	info, err := peer.AddrInfoFromP2pAddr(address)
	if err != nil {
		return nil, err
	}
	cfg := golibp2p.HostConfig{Signer: key}
	if strings.Contains(gateway, "/ws") {
		cfg.TransportOptions = append(cfg.TransportOptions, libp2p.Transport(websocket.New))
	}
	h, err := golibp2p.NewHost(cfg)
	if err != nil {
		return nil, err
	}
	if err = h.Connect(ctx, *info); err != nil {
		h.Close()
		return nil, err
	}
	conn, err := h.NewStream(ctx, info.ID, ProtocolID)
	if err != nil {
		h.Close()
		return nil, err
	}
	f, err := streamio.NewUvarintFramer(conn, streamio.WithMaxInboundFrameBytes(sspprotocol.MaxWireBytes))
	if err != nil {
		h.Close()
		return nil, err
	}
	return &Stream{h, conn, f}, nil
}

func (s *Stream) Close() error {
	_ = s.conn.Reset()
	return s.host.Close()
}

func (s *Stream) Receive(channel string, handle func([]byte) error) error {
	for {
		raw, err := s.frames.ReadFrame()
		if err != nil {
			return err
		}
		p, err := ssp.ParsePublish(raw)
		if err != nil {
			return err
		}
		if p.Channel == channel {
			if err := handle(p.ContentJSON); err != nil {
				return err
			}
		}
	}
}

func (s *Stream) Publish(ctx context.Context, channel string, body []byte) error {
	id, err := ssp.NewRequestID()
	if err != nil {
		return err
	}
	data, err := ssp.NewPublish(id, channel, body)
	if err != nil {
		return err
	}
	return s.action(ctx, id, data, channel, nil)
}

func (s *Stream) Subscribe(ctx context.Context, channel string, handle func([]byte) error) error {
	id, err := ssp.NewRequestID()
	if err != nil {
		return err
	}
	data, err := ssp.NewSubscribe(id, channel)
	if err != nil {
		return err
	}
	return s.action(ctx, id, data, channel, handle)
}

func (s *Stream) action(ctx context.Context, id sspprotocol.RequestID, data []byte, channel string, handle func([]byte) error) error {
	deadline, ok := ctx.Deadline()
	if !ok {
		deadline = time.Now().Add(10 * time.Second)
	}
	if err := s.conn.SetDeadline(deadline); err != nil {
		return err
	}
	defer s.conn.SetDeadline(time.Time{})
	if err := s.frames.WriteFrame(data); err != nil {
		return err
	}
	for {
		raw, err := s.frames.ReadFrame()
		if err != nil {
			return err
		}
		message, err := wire.Parse(raw)
		if err != nil {
			return err
		}
		if message.Kind == sspprotocol.PublishKind && handle != nil {
			p, err := ssp.ParsePublish(raw)
			if err != nil {
				return err
			}
			if p.Channel == channel {
				if err := handle(p.ContentJSON); err != nil {
					return err
				}
			}
			continue
		}
		if message.Kind != sspprotocol.ActionResultKind {
			return errors.New("unexpected SSP action response")
		}
		result, err := ssp.ParseActionResult(raw)
		if err != nil {
			return err
		}
		if result.RequestID != id {
			return errors.New("SSP response request ID mismatch")
		}
		if !result.Success {
			return fmt.Errorf("SSP action rejected: %s", result.ErrorCode)
		}
		return nil
	}
}

// DefaultGateway uses the same network-specific SSP gateways as Keymaster.
func DefaultGateway(network string) string {
	host := "us-gateway.bsv8.com"
	if network == "test" {
		host = "ustest-gateway.bsv8.com"
	}
	return "/dns/" + host + "/tcp/443/tls/ws/p2p/16Uiu2HAmEhfHraPUP1YrYQFy6M8TTbtCZq6A7BGcXi77ZwCS5jxj"
}
