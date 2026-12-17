package client

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"path/filepath"
	"strings"
	"time"
	"unicode"

	"github.com/0b00101010/acquiesce/internal/e2e"
)

// MaxImage is the largest image that can be sent or received.
const MaxImage = 5 << 20

// maxInbound is how many transfers one peer may have in flight towards us.
const maxInbound = 2

// DefaultChunkInterval paces outgoing chunks. The server relays at most 20
// messages a second per client (burst 40); 12 chunks a second (~240 KB/s)
// leaves room for chat messages sent during a transfer.
const DefaultChunkInterval = time.Second / 12

// imageTypes are the formats accepted, by sniffed content (never by the
// name or anything else the sender claims), with the extension used when
// writing them to disk.
var imageTypes = map[string]string{
	"image/png":  ".png",
	"image/jpeg": ".jpg",
	"image/gif":  ".gif",
	"image/webp": ".webp",
	"image/bmp":  ".bmp",
}

// File is an image in transit or received.
type File struct {
	ID   string
	Name string // display name, sanitized
	Mime string // sniffed from the content
	Size int
	Data []byte // complete content (outgoing, or EvFile)
}

// Ext is the file extension that matches the sniffed type.
func (f *File) Ext() string { return imageTypes[f.Mime] }

// SniffImage returns the image type of data, or "" if it is not a supported
// image.
func SniffImage(data []byte) string {
	mime := http.DetectContentType(data)
	if _, ok := imageTypes[mime]; ok {
		return mime
	}
	return ""
}

// SafeName reduces a peer-supplied file name to something harmless to show
// or to use as a base name: no directories, no control characters.
func SafeName(name string) string {
	name = filepath.Base(strings.ReplaceAll(name, "\\", "/"))
	name = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || r == '/' || r == ':' || unicode.Is(unicode.Bidi_Control, r) {
			return -1
		}
		return r
	}, name)
	name = strings.TrimLeft(strings.TrimSpace(name), ".")
	if r := []rune(name); len(r) > 80 {
		name = string(r[:80])
	}
	if name == "" {
		name = "image"
	}
	return name
}

// NewImage checks data and wraps it for SendFile.
func NewImage(name string, data []byte) (*File, error) {
	if len(data) == 0 {
		return nil, errors.New("empty file")
	}
	if len(data) > MaxImage {
		return nil, fmt.Errorf("image too large: %s (max %s)", HumanSize(len(data)), HumanSize(MaxImage))
	}
	mime := SniffImage(data)
	if mime == "" {
		return nil, errors.New("not a supported image (png, jpeg, gif, webp, bmp)")
	}
	id := make([]byte, 8)
	if _, err := rand.Read(id); err != nil {
		return nil, err
	}
	return &File{ID: hex.EncodeToString(id), Name: SafeName(name), Mime: mime, Size: len(data), Data: data}, nil
}

// HumanSize formats a byte count.
func HumanSize(n int) string {
	switch {
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MB", float64(n)/(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%d KB", (n+512)>>10)
	}
	return fmt.Sprintf("%d B", n)
}

func chunkCount(size int) int { return (size + e2e.MaxChunk - 1) / e2e.MaxChunk }

// SendFile sends f to peer over the open chat. It blocks until the last
// chunk is handed to the server (about 4 s per MB), so call it off the UI
// thread. Chat messages can be sent while it runs; other images wait.
// The returned reference (the image's header) is what EvRead refers to.
func (c *Client) SendFile(peer string, f *File) (MsgRef, error) {
	c.mu.Lock()
	s := c.sessions[peer]
	c.mu.Unlock()
	if s == nil {
		return MsgRef{}, fmt.Errorf("no open chat with %s (use /chat %s)", peer, peer)
	}
	c.fileMu.Lock()
	defer c.fileMu.Unlock()
	sum := sha256.Sum256(f.Data)
	n := chunkCount(len(f.Data))
	msgs := []e2e.Inner{{K: e2e.IFile, ID: f.ID, Name: f.Name, Size: len(f.Data), Chunks: n, Sum: sum[:]}}
	for i := 0; i < n; i++ {
		end := min((i+1)*e2e.MaxChunk, len(f.Data))
		msgs = append(msgs, e2e.Inner{K: e2e.IChunk, ID: f.ID, Seq: i, Data: f.Data[i*e2e.MaxChunk : end]})
	}
	var ref MsgRef
	for i, in := range msgs {
		if i > 0 {
			time.Sleep(c.ChunkInterval)
		}
		n, err := c.sealTo(peer, s, in)
		if err != nil {
			return MsgRef{}, err
		}
		if i == 0 {
			ref = refOf(s, n)
		}
	}
	return ref, nil
}

// sealTo seals one inner message on session s, failing if the chat with
// peer has since been closed or restarted.
func (c *Client) sealTo(peer string, s *e2e.Session, in e2e.Inner) (uint64, error) {
	c.sendMu.Lock()
	defer c.sendMu.Unlock()
	c.mu.Lock()
	if c.sessions[peer] != s {
		c.mu.Unlock()
		return 0, fmt.Errorf("chat with %s ended during the transfer", peer)
	}
	env, err := s.Seal(in)
	c.mu.Unlock()
	if err != nil {
		return 0, err
	}
	return env.N, c.send(peer, env)
}

// inFile is a transfer being received.
type inFile struct {
	File
	chunks int
	sum    []byte
	next   int
	buf    bytes.Buffer
}

// onFileLocked handles file headers and chunks. Caller holds c.mu.
func (c *Client) onFileLocked(from string, in e2e.Inner) []Event {
	fail := func(f *inFile, why string) []Event {
		delete(c.inbound[from], f.ID)
		return []Event{{Kind: EvFileFailed, Peer: from, File: &File{ID: f.ID, Name: f.Name, Size: f.Size},
			Text: "image " + f.Name + " from " + from + " dropped: " + why}}
	}
	switch in.K {
	case e2e.IFile:
		info := func(why string) []Event {
			return []Event{{Kind: EvInfo, Peer: from, Text: "refused an image from " + from + ": " + why}}
		}
		switch {
		case in.ID == "" || len(in.Sum) != sha256.Size:
			return info("malformed header")
		case in.Size <= 0 || in.Size > MaxImage:
			return info(fmt.Sprintf("size %s over the %s limit", HumanSize(in.Size), HumanSize(MaxImage)))
		case in.Chunks != chunkCount(in.Size):
			return info("malformed header")
		case len(c.inbound[from]) >= maxInbound:
			return info("too many transfers at once")
		}
		if c.inbound[from] == nil {
			c.inbound[from] = map[string]*inFile{}
		}
		if _, dup := c.inbound[from][in.ID]; dup {
			return info("duplicate transfer id")
		}
		f := &inFile{File: File{ID: in.ID, Name: SafeName(in.Name), Size: in.Size}, chunks: in.Chunks, sum: in.Sum}
		f.buf.Grow(in.Size)
		c.inbound[from][in.ID] = f
		meta := f.File
		return []Event{{Kind: EvFileStart, Peer: from, File: &meta}}
	case e2e.IChunk:
		f := c.inbound[from][in.ID]
		if f == nil {
			return nil
		}
		if in.Seq != f.next {
			return fail(f, "a piece went missing (was the sender rate limited?)")
		}
		if f.buf.Len()+len(in.Data) > f.Size {
			return fail(f, "more data than announced")
		}
		f.buf.Write(in.Data)
		f.next++
		if f.next < f.chunks {
			return nil
		}
		data := f.buf.Bytes()
		if len(data) != f.Size {
			return fail(f, "size does not match")
		}
		if sum := sha256.Sum256(data); !bytes.Equal(sum[:], f.sum) {
			return fail(f, "checksum does not match")
		}
		mime := SniffImage(data)
		if mime == "" {
			return fail(f, "not a supported image")
		}
		delete(c.inbound[from], f.ID)
		done := f.File
		done.Mime, done.Data = mime, data
		return []Event{{Kind: EvFile, Peer: from, File: &done}}
	}
	return nil
}
