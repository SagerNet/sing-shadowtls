package shadowtls

import (
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"

	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	E "github.com/sagernet/sing/common/exceptions"
	N "github.com/sagernet/sing/common/network"
)

type shadowConn struct {
	net.Conn
	writer           N.ExtendedWriter
	vectorisedWriter N.VectorisedWriter
	readRemaining    int
}

func newConn(conn net.Conn) *shadowConn {
	return &shadowConn{
		Conn:             conn,
		writer:           bufio.NewExtendedWriter(conn),
		vectorisedWriter: bufio.NewVectorisedWriter(conn),
	}
}

func (c *shadowConn) Read(p []byte) (n int, err error) {
	if c.readRemaining > 0 {
		if len(p) > c.readRemaining {
			p = p[:c.readRemaining]
		}
		n, err = c.Conn.Read(p)
		c.readRemaining -= n
		return
	}
	var tlsHeader [5]byte
	_, err = io.ReadFull(c.Conn, tlsHeader[:])
	if err != nil {
		return
	}
	length := int(binary.BigEndian.Uint16(tlsHeader[3:5]))
	if tlsHeader[0] != 23 {
		return 0, E.New("unexpected TLS record type: ", tlsHeader[0])
	}
	readLen := len(p)
	if readLen > length {
		readLen = length
	}
	n, err = c.Conn.Read(p[:readLen])
	if err != nil {
		return
	}
	c.readRemaining = length - n
	return
}

func (c *shadowConn) Write(p []byte) (n int, err error) {
	if len(p) == 0 {
		return 0, nil
	}
	err = c.writeBytes(p)
	if err == nil {
		n = len(p)
	}
	return
}

func (c *shadowConn) WriteBuffer(buffer *buf.Buffer) error {
	dataLen := buffer.Len()
	if dataLen == 0 {
		buffer.Release()
		return nil
	}
	if dataLen <= tlsMaxPlaintextSize {
		putRecordHeader(buffer.ExtendHeader(tlsHeaderSize), dataLen)
		return c.writer.WriteBuffer(buffer)
	}
	defer buffer.Release()
	return c.writeBytes(buffer.Bytes())
}

func (c *shadowConn) writeBytes(p []byte) error {
	records := appendRecords(nil, p, tlsHeaderSize, N.CalculateFrontHeadroom(c.Conn), N.CalculateRearHeadroom(c.Conn), func(header []byte, payload []byte) {
		putRecordHeader(header, len(payload))
	})
	if len(records) == 1 {
		return c.writer.WriteBuffer(records[0])
	}
	return c.vectorisedWriter.WriteVectorised(records)
}

func (c *shadowConn) WriteVectorised(buffers []*buf.Buffer) error {
	var (
		records        = make([]*buf.Buffer, 0, len(buffers))
		oversized      []*buf.Buffer
		headroomLoaded bool
		frontHeadroom  int
		rearHeadroom   int
	)
	defer func() {
		buf.ReleaseMulti(oversized)
	}()
	for _, buffer := range buffers {
		dataLen := buffer.Len()
		if dataLen == 0 {
			buffer.Release()
			continue
		}
		if dataLen <= tlsMaxPlaintextSize {
			putRecordHeader(buffer.ExtendHeader(tlsHeaderSize), dataLen)
			records = append(records, buffer)
			continue
		}
		if !headroomLoaded {
			frontHeadroom = N.CalculateFrontHeadroom(c.Conn)
			rearHeadroom = N.CalculateRearHeadroom(c.Conn)
			headroomLoaded = true
		}
		records = appendRecords(records, buffer.Bytes(), tlsHeaderSize, frontHeadroom, rearHeadroom, func(header []byte, payload []byte) {
			putRecordHeader(header, len(payload))
		})
		oversized = append(oversized, buffer)
	}
	if len(records) == 0 {
		return nil
	}
	return c.vectorisedWriter.WriteVectorised(records)
}

func putRecordHeader(header []byte, payloadLen int) {
	header[0] = applicationData
	binary.BigEndian.PutUint16(header[1:3], tls.VersionTLS12)
	binary.BigEndian.PutUint16(header[3:5], uint16(payloadLen))
}

func (c *shadowConn) FrontHeadroom() int {
	return tlsHeaderSize
}

func (c *shadowConn) WriterMTU() int {
	return tlsMaxPlaintextSize
}

func (c *shadowConn) NeedAdditionalReadDeadline() bool {
	return true
}

func (c *shadowConn) Upstream() any {
	return c.Conn
}

var (
	_ N.ExtendedWriter    = (*shadowConn)(nil)
	_ N.VectorisedWriter  = (*shadowConn)(nil)
	_ N.FrontHeadroom     = (*shadowConn)(nil)
	_ N.WriterWithMTU     = (*shadowConn)(nil)
	_ common.WithUpstream = (*shadowConn)(nil)
)
