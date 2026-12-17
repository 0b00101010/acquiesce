package tui

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/0b00101010/acquiesce/internal/client"
	"github.com/0b00101010/acquiesce/internal/identity"
	"github.com/charmbracelet/bubbles/textinput"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
)

// Images are numbered once per run ([Image #1], [Image #2]…) across all
// conversations. Their content stays in memory; it reaches the disk only
// when the user opens (temporary file, removed on exit) or saves one.

type imgState int

const (
	imgSending imgState = iota
	imgSent
	imgReceiving
	imgReceived
	imgFailed
)

type img struct {
	n     int
	peer  string
	mine  bool
	file  *client.File // Data is nil until received, and after eviction
	state imgState
	path  string // temporary copy written by /open
}

// maxImageMemory bounds the image data kept for /open and /save; the oldest
// images are forgotten first.
const maxImageMemory = 64 << 20

var stImg = lipgloss.NewStyle().Foreground(lipgloss.Color("14")).Underline(true)

var placeholderRE = regexp.MustCompile(`\[Image #(\d+)\]`)

func placeholder(n int) string { return fmt.Sprintf("[Image #%d]", n) }

// tempDir holds the copies written by /open. It is shared by every copy of
// the model so that Run can remove it on exit.
type tempDir struct{ path string }

func (t *tempDir) get() (string, error) {
	if t.path == "" {
		p, err := os.MkdirTemp("", "acquiesce-")
		if err != nil {
			return "", err
		}
		t.path = p
	}
	return t.path, nil
}

func (t *tempDir) remove() {
	if t.path != "" {
		os.RemoveAll(t.path)
		t.path = ""
	}
}

type clipImageMsg struct{ data []byte }
type sentImageMsg struct {
	n   int
	ref client.MsgRef
	err error
}

// pasteImage reads an image from the clipboard; without one it falls back to
// the input's ordinary text paste.
func pasteImage() tea.Msg {
	if data := clipboardImage(); data != nil {
		return clipImageMsg{data}
	}
	return textinput.Paste()
}

// newImage registers an image and returns its number.
func (m *Model) newImage(peer string, mine bool, f *client.File, st imgState) int {
	m.nextImg++
	m.images[m.nextImg] = &img{n: m.nextImg, peer: peer, mine: mine, file: f, state: st}
	m.evictImages()
	return m.nextImg
}

func (m *Model) evictImages() {
	total := 0
	for n := m.nextImg; n > 0; n-- {
		im := m.images[n]
		if im == nil || im.file == nil || im.file.Data == nil {
			continue
		}
		total += len(im.file.Data)
		if total > maxImageMemory && im.state != imgSending {
			im.file.Data = nil
		}
	}
}

// attach puts an image into the input as a [Image #n] placeholder; it is
// sent when the message is.
func (m *Model) attach(f *client.File) {
	n := m.newImage("", true, f, imgSending)
	m.attached[n] = true
	ph := placeholder(n)
	val := []rune(m.input.Value())
	pos := m.input.Position()
	if pos > 0 && val[pos-1] != ' ' {
		ph = " " + ph
	}
	out := append(append(append([]rune{}, val[:pos]...), []rune(ph+" ")...), val[pos:]...)
	m.input.SetValue(string(out))
	m.input.SetCursor(pos + len([]rune(ph)) + 1)
}

// takeAttachments removes the [Image #n] placeholders of attached images
// from text and returns them in order. Anything left attached is dropped.
func (m *Model) takeAttachments(text string) (string, []int) {
	var ns []int
	text = placeholderRE.ReplaceAllStringFunc(text, func(s string) string {
		n, _ := strconv.Atoi(placeholderRE.FindStringSubmatch(s)[1])
		if !m.attached[n] {
			return s
		}
		delete(m.attached, n)
		ns = append(ns, n)
		return ""
	})
	for n := range m.attached {
		delete(m.images, n)
	}
	m.attached = map[int]bool{}
	return strings.Join(strings.Fields(text), " "), ns
}

// sendImage starts sending image n to peer and shows it in the conversation.
func (m *Model) sendImage(peer string, n int) tea.Cmd {
	im := m.images[n]
	im.peer = peer
	if !m.c.HasSession(peer) {
		delete(m.images, n)
		m.warn(peer, fmt.Sprintf("no open chat with %s: %s not sent (use /chat %s)", peer, im.file.Name, peer))
		return nil
	}
	im.state = imgSending
	m.add(line{peer: peer, who: identity.Tag(m.c.Me.ID, m.c.Me.Pub), mine: true, img: n})
	c, f := m.c, im.file
	return func() tea.Msg {
		ref, err := c.SendFile(peer, f)
		return sentImageMsg{n, ref, err}
	}
}

func (m *Model) onSent(msg sentImageMsg) {
	im := m.images[msg.n]
	if im == nil {
		return
	}
	if msg.err != nil {
		im.state = imgFailed
		m.warn(im.peer, "image #"+strconv.Itoa(msg.n)+" not sent: "+msg.err.Error())
		return
	}
	im.state = imgSent
	for i := range m.lines {
		if l := &m.lines[i]; l.mine && l.img == msg.n {
			l.ref = msg.ref
			m.applyRead(l) // the receipt may have come while it was still sending
		}
	}
}

func transferKey(peer, id string) string { return peer + "\x00" + id }

func (m *Model) onFileEvent(ev client.Event) {
	switch ev.Kind {
	case client.EvFileStart:
		if m.hidden {
			m.hiddenN++
		}
		n := m.newImage(ev.Peer, false, ev.File, imgReceiving)
		m.transfers[transferKey(ev.Peer, ev.File.ID)] = n
		m.add(line{peer: ev.Peer, who: m.tag(ev.Peer), img: n, ref: ev.Ref})
		m.lastIn[ev.Peer] = ev.Ref
	case client.EvFile:
		k := transferKey(ev.Peer, ev.File.ID)
		if im := m.images[m.transfers[k]]; im != nil {
			im.file, im.state = ev.File, imgReceived
			m.evictImages()
		}
		delete(m.transfers, k)
	case client.EvFileFailed:
		k := transferKey(ev.Peer, ev.File.ID)
		if im := m.images[m.transfers[k]]; im != nil {
			im.state = imgFailed
		}
		delete(m.transfers, k)
		m.warn(ev.Peer, ev.Text)
	}
}

// abortTransfers marks images still arriving from peer as failed (the chat
// ended under them).
func (m *Model) abortTransfers(peer string) {
	for k, n := range m.transfers {
		if strings.HasPrefix(k, peer+"\x00") {
			if im := m.images[n]; im != nil {
				im.state = imgFailed
			}
			delete(m.transfers, k)
		}
	}
}

// dropImages forgets the images of peer ("" = all) and their temporary copies.
func (m *Model) dropImages(peer string) {
	for n, im := range m.images {
		if m.attached[n] || peer != "" && im.peer != peer {
			continue
		}
		if im.path != "" {
			os.Remove(im.path)
		}
		delete(m.images, n)
	}
	for k := range m.transfers {
		if peer == "" || strings.HasPrefix(k, peer+"\x00") {
			delete(m.transfers, k)
		}
	}
}

// pickImage resolves an /open or /save argument: a number (with or without
// #), or "" for the latest image in the current conversation.
func (m Model) pickImage(arg string) (*img, error) {
	if arg == "" {
		for n := m.nextImg; n > 0; n-- {
			im := m.images[n]
			if im != nil && !m.attached[n] && im.file.Data != nil && (m.compact || im.peer == m.active) {
				return im, nil
			}
		}
		return nil, fmt.Errorf("no image here yet")
	}
	n, err := strconv.Atoi(strings.TrimPrefix(arg, "#"))
	im := m.images[n]
	if err != nil || im == nil || m.attached[n] {
		return nil, fmt.Errorf("no image #%s", strings.TrimPrefix(arg, "#"))
	}
	switch {
	case im.state == imgReceiving:
		return nil, fmt.Errorf("image #%d is still arriving", n)
	case im.file.Data == nil:
		return nil, fmt.Errorf("image #%d is no longer in memory", n)
	}
	return im, nil
}

func (m *Model) openImage(arg string) {
	im, err := m.pickImage(arg)
	if err != nil {
		m.sys(m.active, err.Error())
		return
	}
	if m.cfg.NoStore {
		m.sys(m.active, "--no-store: images stay in memory, so /open is off. /save "+strconv.Itoa(im.n)+" [path] writes it where you choose.")
		return
	}
	if im.path == "" {
		dir, err := m.tmp.get()
		if err != nil {
			m.warn(m.active, err.Error())
			return
		}
		p, err := writeNew(filepath.Join(dir, fmt.Sprintf("image-%d%s", im.n, im.file.Ext())), im.file.Data)
		if err != nil {
			m.warn(m.active, err.Error())
			return
		}
		im.path = p
	}
	if err := openFile(im.path); err != nil {
		m.warn(m.active, "could not open a viewer ("+err.Error()+"). /save "+strconv.Itoa(im.n)+" writes it to Downloads instead.")
	}
}

// saveImage handles /save [n] [path].
func (m *Model) saveImage(args string) {
	arg, dest, _ := strings.Cut(strings.TrimSpace(args), " ")
	if _, err := strconv.Atoi(strings.TrimPrefix(arg, "#")); err != nil && arg != "" {
		arg, dest = "", strings.TrimSpace(args) // only a path was given
	}
	im, err := m.pickImage(arg)
	if err != nil {
		m.sys(m.active, err.Error())
		return
	}
	dest = strings.Trim(strings.TrimSpace(dest), `"'`)
	if strings.HasPrefix(dest, "~/") || dest == "~" {
		if home, err := os.UserHomeDir(); err == nil {
			dest = filepath.Join(home, dest[1:])
		}
	}
	if dest == "" {
		dest = defaultSaveDir()
	}
	if st, err := os.Stat(dest); err == nil && st.IsDir() {
		name := im.file.Name
		name = strings.TrimSuffix(name, filepath.Ext(name)) + im.file.Ext()
		dest = filepath.Join(dest, name)
	} else if !strings.EqualFold(filepath.Ext(dest), im.file.Ext()) &&
		!(im.file.Ext() == ".jpg" && strings.EqualFold(filepath.Ext(dest), ".jpeg")) {
		dest += im.file.Ext() // keep the extension true to the content
	}
	p, err := writeNew(dest, im.file.Data)
	if err != nil {
		m.warn(m.active, "save failed: "+err.Error())
		return
	}
	if abs, err := filepath.Abs(p); err == nil {
		p = abs
	}
	m.sys(m.active, fmt.Sprintf("image #%d saved to %s", im.n, p))
}

// renderImage is the text of an image line after the sender tag.
func (m Model) renderImage(n int) string {
	im := m.images[n]
	if im == nil {
		return stSys.Render("[image removed]")
	}
	meta := im.file.Name + " · " + client.HumanSize(im.file.Size)
	switch {
	case im.state == imgSending:
		meta += " · sending…"
	case im.state == imgReceiving:
		meta += " · receiving…"
	case im.state == imgFailed:
		meta += " · failed"
	case im.file.Data == nil:
		meta += " · expired"
	case !im.mine:
		meta += " · /open " + strconv.Itoa(n)
	}
	return stImg.Render(placeholder(n)) + " " + stSys.Render(meta)
}
