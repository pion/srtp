// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

package srtp

import (
	"encoding/binary"
	"io"
	"net"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/pion/rtp"
	"github.com/pion/transport/v5/packetio"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type noopConn struct{ closed chan struct{} }

func newNoopConn() *noopConn { return &noopConn{closed: make(chan struct{})} }
func (c *noopConn) Read([]byte) (n int, err error) {
	<-c.closed

	return 0, io.EOF
}
func (c *noopConn) Write(b []byte) (n int, err error) { return len(b), nil }
func (c *noopConn) Close() error {
	close(c.closed)

	return nil
}
func (c *noopConn) LocalAddr() net.Addr              { return nil }
func (c *noopConn) RemoteAddr() net.Addr             { return nil }
func (c *noopConn) SetDeadline(time.Time) error      { return nil }
func (c *noopConn) SetReadDeadline(time.Time) error  { return nil }
func (c *noopConn) SetWriteDeadline(time.Time) error { return nil }

func TestPeek(t *testing.T) {
	firstBuffer := []byte{0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA}
	secondBuffer := []byte{0xBB, 0xBB, 0xBB}
	thirdBuffer := []byte{0xCC, 0xCC, 0xCC}

	stream := &ReadStreamSRTP{}
	assert.NoError(t, stream.init(&SessionSRTP{}, 1234))

	t.Run("Short Peek", func(t *testing.T) {
		err := stream.write(firstBuffer, nil)
		assert.NoError(t, err)

		readBuff := make([]byte, 1)
		_, err = stream.Peek(readBuff)
		assert.Error(t, err, io.ErrShortBuffer)
	})

	t.Run("Short Read", func(t *testing.T) {
		err := stream.write(firstBuffer, nil)
		assert.NoError(t, err)

		readBuff := make([]byte, 6)
		n, err := stream.Peek(readBuff)
		assert.NoError(t, err)
		assert.Equal(t, n, 6)
		assert.Equal(t, readBuff, firstBuffer)

		n, err = stream.Read([]byte{})
		assert.Error(t, err, io.ErrShortBuffer)
		assert.Equal(t, n, 0)
		assert.Equal(t, readBuff, firstBuffer)

		n, err = stream.Read(readBuff)
		assert.NoError(t, err)
		assert.Equal(t, n, 6)
		assert.Equal(t, readBuff, firstBuffer)
	})

	t.Run("Single Peek", func(t *testing.T) {
		err := stream.write(firstBuffer, nil)
		assert.NoError(t, err)

		readBuff := make([]byte, 6)

		n, err := stream.Peek(readBuff)
		assert.NoError(t, err)
		assert.Equal(t, n, 6)
		assert.Equal(t, readBuff, firstBuffer)

		n, err = stream.Read(readBuff)
		assert.NoError(t, err)
		assert.Equal(t, n, 6)
		assert.Equal(t, readBuff, firstBuffer)
	})

	t.Run("Multi Peek", func(t *testing.T) {
		err := stream.write(firstBuffer, nil)
		assert.NoError(t, err)

		err = stream.write(secondBuffer, nil)
		assert.NoError(t, err)

		err = stream.write(thirdBuffer, nil)
		assert.NoError(t, err)

		readBuff := make([]byte, 6)

		n, err := stream.Peek(readBuff)
		assert.NoError(t, err)
		assert.Equal(t, n, 6)
		assert.Equal(t, readBuff[:n], firstBuffer)

		n, err = stream.Peek(readBuff)
		assert.NoError(t, err)
		assert.Equal(t, n, 3)
		assert.Equal(t, readBuff[:n], secondBuffer)

		n, err = stream.Peek(readBuff)
		assert.NoError(t, err)
		assert.Equal(t, n, 3)
		assert.Equal(t, readBuff[:n], thirdBuffer)

		n, err = stream.Read(readBuff)
		assert.NoError(t, err)
		assert.Equal(t, n, 6)
		assert.Equal(t, readBuff[:n], firstBuffer)

		n, err = stream.Read(readBuff)
		assert.NoError(t, err)
		assert.Equal(t, n, 3)
		assert.Equal(t, readBuff[:n], secondBuffer)

		n, err = stream.Read(readBuff)
		assert.NoError(t, err)
		assert.Equal(t, n, 3)
		assert.Equal(t, readBuff[:n], thirdBuffer)
	})
}

// A Peek waiting for a packet must not delay, drop or reorder packets for Read.
func TestPeekConcurrentRead(t *testing.T) {
	stream := &ReadStreamSRTP{}
	require.NoError(t, stream.init(&SessionSRTP{}, 1234))

	peekDone := make(chan error, 1)
	go func() {
		buf := make([]byte, 4)
		for {
			if _, err := stream.Peek(buf); err != nil {
				peekDone <- err

				return
			}
		}
	}()

	buf := make([]byte, 4)
	for i := range uint32(1000) {
		require.NoError(t, stream.SetReadDeadline(time.Now().Add(5*time.Second)))
		require.NoError(t, stream.write(binary.BigEndian.AppendUint32(nil, i), nil))
		n, err := stream.Read(buf)
		require.NoError(t, err)
		require.Equal(t, i, binary.BigEndian.Uint32(buf[:n]))
	}

	require.NoError(t, stream.Close())
	require.ErrorIs(t, <-peekDone, io.EOF)
}

// Packets saved by Peek stay readable while another Peek waits for more.
func TestReadDuringBlockedPeek(t *testing.T) {
	stream := &ReadStreamSRTP{}
	require.NoError(t, stream.init(&SessionSRTP{}, 1234))
	require.NoError(t, stream.write([]byte{0xAA}, nil))
	_, err := stream.Peek(make([]byte, 1))
	require.NoError(t, err)

	peekDone := make(chan error, 1)
	go func() {
		_, peekErr := stream.Peek(make([]byte, 1))
		peekDone <- peekErr
	}()
	time.Sleep(10 * time.Millisecond)

	readDone := make(chan error, 1)
	go func() {
		_, readErr := stream.Read(make([]byte, 1))
		readDone <- readErr
	}()
	select {
	case err = <-readDone:
		require.NoError(t, err)
	case <-time.After(5 * time.Second):
		require.FailNow(t, "Read blocked behind Peek")
	}

	require.NoError(t, stream.SetReadDeadline(time.Now()))
	require.ErrorIs(t, <-peekDone, os.ErrDeadlineExceeded)
	require.NoError(t, stream.Close())
}

func TestBufferFactory(t *testing.T) {
	wg := sync.WaitGroup{}
	wg.Add(2)
	conn := newNoopConn()
	bf := func(_ packetio.BufferPacketType, _ uint32) io.ReadWriteCloser {
		wg.Done()

		return &packetBuffer{Buffer: packetio.NewBuffer()}
	}
	rtpSession, err := NewSessionSRTP(conn, &Config{
		Keys: SessionKeys{
			LocalMasterKey:   make([]byte, 16),
			LocalMasterSalt:  make([]byte, 14),
			RemoteMasterKey:  make([]byte, 16),
			RemoteMasterSalt: make([]byte, 14),
		},
		BufferFactory: bf,
		Profile:       ProtectionProfileAes128CmHmacSha1_80,
	})
	assert.NoError(t, err)
	rtcpSession, err := NewSessionSRTCP(conn, &Config{
		Keys: SessionKeys{
			LocalMasterKey:   make([]byte, 16),
			LocalMasterSalt:  make([]byte, 14),
			RemoteMasterKey:  make([]byte, 16),
			RemoteMasterSalt: make([]byte, 14),
		},
		BufferFactory: bf,
		Profile:       ProtectionProfileAes128CmHmacSha1_80,
	})
	assert.NoError(t, err)

	_, _ = rtpSession.OpenReadStream(123)
	_, _ = rtcpSession.OpenReadStream(123)

	wg.Wait()
}

func benchmarkWrite(b *testing.B, profile ProtectionProfile, size int) {
	b.Helper()

	conn := newNoopConn()

	keyLen, err := profile.KeyLen()
	if err != nil {
		b.Fatal(err)
	}
	saltLen, err := profile.SaltLen()
	if err != nil {
		b.Fatal(err)
	}

	config := &Config{
		Keys: SessionKeys{
			LocalMasterKey:   make([]byte, keyLen),
			LocalMasterSalt:  make([]byte, saltLen),
			RemoteMasterKey:  make([]byte, keyLen),
			RemoteMasterSalt: make([]byte, saltLen),
		},
		Profile: profile,
	}

	session, err := NewSessionSRTP(conn, config)
	if err != nil {
		b.Fatal(err)
	}

	ws, err := session.OpenWriteStream()
	if err != nil {
		b.Fatal(err)
	}

	packet := &rtp.Packet{
		Header: rtp.Header{
			Version: 2,
			SSRC:    322,
		},
		Payload: make([]byte, size),
	}

	packetRaw, err := packet.Marshal()
	if err != nil {
		b.Fatal(err)
	}

	b.SetBytes(int64(len(packetRaw)))
	b.ResetTimer()

	for i := 0; i < b.N; i++ {
		packet.Header.SequenceNumber++

		_, err = ws.Write(packetRaw)
		if err != nil {
			b.Fatal(err)
		}
	}

	err = session.Close()
	if err != nil {
		b.Fatal(err)
	}
}

func BenchmarkWrite(b *testing.B) {
	b.Run("CTR-100", func(b *testing.B) {
		benchmarkWrite(b, profileCTR, 100)
	})
	b.Run("CTR-1000", func(b *testing.B) {
		benchmarkWrite(b, profileCTR, 1000)
	})
	b.Run("GCM-100", func(b *testing.B) {
		benchmarkWrite(b, profileGCM, 100)
	})
	b.Run("GCM-1000", func(b *testing.B) {
		benchmarkWrite(b, profileGCM, 1000)
	})
}

func benchmarkWriteRTP(b *testing.B, profile ProtectionProfile, size int) {
	b.Helper()

	conn := &noopConn{
		closed: make(chan struct{}),
	}

	keyLen, err := profile.KeyLen()
	if err != nil {
		b.Fatal(err)
	}
	saltLen, err := profile.SaltLen()
	if err != nil {
		b.Fatal(err)
	}

	config := &Config{
		Keys: SessionKeys{
			LocalMasterKey:   make([]byte, keyLen),
			LocalMasterSalt:  make([]byte, saltLen),
			RemoteMasterKey:  make([]byte, keyLen),
			RemoteMasterSalt: make([]byte, saltLen),
		},
		Profile: profile,
	}

	session, err := NewSessionSRTP(conn, config)
	if err != nil {
		b.Fatal(err)
	}

	ws, err := session.OpenWriteStream()
	if err != nil {
		b.Fatal(err)
	}

	header := &rtp.Header{
		Version: 2,
		SSRC:    322,
	}

	payload := make([]byte, size)

	b.SetBytes(int64(header.MarshalSize() + len(payload)))
	b.ResetTimer()

	for i := 0; i < b.N; i++ {
		header.SequenceNumber++

		_, err = ws.WriteRTP(header, payload)
		if err != nil {
			b.Fatal(err)
		}
	}

	err = session.Close()
	if err != nil {
		b.Fatal(err)
	}
}

func BenchmarkWriteRTP(b *testing.B) {
	b.Run("CTR-100", func(b *testing.B) {
		benchmarkWriteRTP(b, profileCTR, 100)
	})
	b.Run("CTR-1000", func(b *testing.B) {
		benchmarkWriteRTP(b, profileCTR, 1000)
	})
	b.Run("GCM-100", func(b *testing.B) {
		benchmarkWriteRTP(b, profileGCM, 100)
	})
	b.Run("GCM-1000", func(b *testing.B) {
		benchmarkWriteRTP(b, profileGCM, 1000)
	})
}
