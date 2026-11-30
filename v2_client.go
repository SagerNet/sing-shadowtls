package shadowtls

import (
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/buf"
	N "github.com/sagernet/sing/common/network"
)

type clientConn struct {
	*shadowConn
	hashConn *hashReadConn
}

func newClientConn(hashConn *hashReadConn) *clientConn {
	return &clientConn{newConn(hashConn.Conn), hashConn}
}

func (c *clientConn) Write(p []byte) (n int, err error) {
	if c.hashConn != nil {
		sum := c.hashConn.Sum()
		c.hashConn = nil
		frontHeadroom := N.CalculateFrontHeadroom(c.Conn)
		rearHeadroom := N.CalculateRearHeadroom(c.Conn)
		firstLen := min(len(p), tlsMaxPlaintextSize-len(sum))
		var records []*buf.Buffer
		if frontHeadroom == 0 && rearHeadroom == 0 {
			var header [tlsHeaderSize]byte
			putRecordHeader(header[:], len(sum)+firstLen)
			records = append(records, buf.As(header[:]), buf.As(sum))
			if firstLen > 0 {
				records = append(records, buf.As(p[:firstLen]))
			}
		} else {
			record := buf.NewSize(frontHeadroom + tlsHeaderSize + len(sum) + firstLen + rearHeadroom)
			record.Resize(frontHeadroom+tlsHeaderSize, 0)
			common.Must1(record.Write(sum))
			common.Must1(record.Write(p[:firstLen]))
			putRecordHeader(record.ExtendHeader(tlsHeaderSize), len(sum)+firstLen)
			records = append(records, record)
		}
		if len(p) > firstLen {
			records = appendRecords(records, p[firstLen:], tlsHeaderSize, frontHeadroom, rearHeadroom, func(header []byte, payload []byte) {
				putRecordHeader(header, len(payload))
			})
		}
		if len(records) == 1 {
			err = c.writer.WriteBuffer(records[0])
		} else {
			err = c.vectorisedWriter.WriteVectorised(records)
		}
		if err == nil {
			n = len(p)
		}
		return
	}
	return c.shadowConn.Write(p)
}

func (c *clientConn) WriteBuffer(buffer *buf.Buffer) error {
	if c.hashConn != nil {
		if buffer.IsEmpty() {
			buffer.Release()
			return nil
		}
		copy(buffer.ExtendHeader(8), c.hashConn.Sum())
		c.hashConn = nil
	}
	return c.shadowConn.WriteBuffer(buffer)
}

func (c *clientConn) WriteVectorised(buffers []*buf.Buffer) error {
	if c.hashConn != nil {
		for _, buffer := range buffers {
			if buffer.IsEmpty() {
				continue
			}
			copy(buffer.ExtendHeader(8), c.hashConn.Sum())
			c.hashConn = nil
			break
		}
	}
	return c.shadowConn.WriteVectorised(buffers)
}

func (c *clientConn) FrontHeadroom() int {
	if c.hashConn != nil {
		return tlsHeaderSize + 8
	}
	return tlsHeaderSize
}

func (c *clientConn) WriterMTU() int {
	if c.hashConn != nil {
		return tlsMaxPlaintextSize - 8
	}
	return tlsMaxPlaintextSize
}

var (
	_ N.ExtendedWriter   = (*clientConn)(nil)
	_ N.VectorisedWriter = (*clientConn)(nil)
	_ N.FrontHeadroom    = (*clientConn)(nil)
	_ N.WriterWithMTU    = (*clientConn)(nil)
)
