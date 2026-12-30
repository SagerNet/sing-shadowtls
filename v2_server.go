package shadowtls

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"os"

	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	"github.com/sagernet/sing/common/logger"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/task"
)

func copyUntilHandshakeFinishedV2(ctx context.Context, logger logger.ContextLogger, dst net.Conn, src io.Reader, hash *hashWriteConn, fallbackAfter int) (*buf.Buffer, error) {
	var tlsHdr [tlsHeaderSize]byte
	var applicationDataCount int
	for {
		_, err := io.ReadFull(src, tlsHdr[:])
		if err != nil {
			return nil, err
		}
		length := binary.BigEndian.Uint16(tlsHdr[3:])
		if tlsHdr[0] == applicationData {
			data := buf.NewSize(int(length))
			_, err = data.ReadFullFrom(src, int(length))
			if err != nil {
				data.Release()
				return nil, err
			}
			checksum, lastChecksum, hasContent := hash.Sums()
			if hasContent && length >= 8 {
				if bytes.Equal(data.To(8), checksum) {
					logger.TraceContext(ctx, "match current hashcode")
					data.Advance(8)
					return data, nil
				} else if lastChecksum != nil && bytes.Equal(data.To(8), lastChecksum) {
					logger.TraceContext(ctx, "match last hashcode")
					data.Advance(8)
					return data, nil
				} else {
					logger.TraceContext(ctx, "hashcode mismatch")
				}
			}
			_, err = io.Copy(dst, io.MultiReader(bytes.NewReader(tlsHdr[:]), data))
			data.Release()
			applicationDataCount++
		} else {
			_, err = io.Copy(dst, io.MultiReader(bytes.NewReader(tlsHdr[:]), io.LimitReader(src, int64(length))))
		}
		if err != nil {
			return nil, err
		}
		if applicationDataCount > fallbackAfter {
			return nil, os.ErrPermission
		}
	}
}

func relayFallbackV2(ctx context.Context, conn net.Conn, handshakeConn net.Conn, downloadDone <-chan error) error {
	closeWrite := func(conn net.Conn) error {
		writer, _ := N.UnwrapCountWriter(conn, nil)
		if writeCloser, ok := N.UnwrapWriter(writer).(N.WriteCloser); ok {
			return writeCloser.CloseWrite()
		}
		return conn.Close()
	}
	var group task.Group
	group.Append("upload", func(ctx context.Context) error {
		_, err := bufio.Copy(handshakeConn, conn)
		if err != nil {
			return err
		}
		return closeWrite(handshakeConn)
	})
	group.Append("download", func(ctx context.Context) error {
		err := <-downloadDone
		if err != nil {
			return err
		}
		return closeWrite(conn)
	})
	group.FastFail()
	group.Cleanup(func() {
		conn.Close()
		handshakeConn.Close()
	})
	return group.Run(ctx)
}
