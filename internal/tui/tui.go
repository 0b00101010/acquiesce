// Package tui is the terminal interface: a login screen, then either the
// panel layout (user list | conversation | input) or the compact one-line
// layout. Ctrl+L switches between them.
package tui

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/0b00101010/acquiesce/internal/client"
	"github.com/0b00101010/acquiesce/internal/emoji"
	"github.com/0b00101010/acquiesce/internal/identity"
	"github.com/0b00101010/acquiesce/internal/store"
	"github.com/charmbracelet/bubbles/textinput"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
)

// Config is what the TUI needs to log in.
type Config struct {
	Server      string
	Compact     bool
	Servers     *store.Store
	Peers       *store.Store
	KDF         identity.KDFParams
	StoreNotice string // shown after login (where TOFU records live)
	NoStore     bool   // write nothing to disk: no temporary copies for /open
}

var (
	stMe     = lipgloss.NewStyle().Foreground(lipgloss.Color("12")).Bold(true)
	stPeer   = lipgloss.NewStyle().Foreground(lipgloss.Color("10")).Bold(true)
	stSys    = lipgloss.NewStyle().Foreground(lipgloss.Color("8"))
	stWarn   = lipgloss.NewStyle().Foreground(lipgloss.Color("9")).Bold(true)
	stTitle  = lipgloss.NewStyle().Foreground(lipgloss.Color("0")).Background(lipgloss.Color("6")).Padding(0, 1)
	stSel    = lipgloss.NewStyle().Reverse(true)
	stBorder = lipgloss.NewStyle().Border(lipgloss.NormalBorder(), false, true, false, false).BorderForeground(lipgloss.Color("8"))
)

type lineKind int

const (
	lkMsg lineKind = iota
	lkSys
	lkWarn
)

type line struct {
	peer string // conversation it belongs to; "" = global
	who  string // rendered sender tag, for lkMsg
	mine bool
	text string
	img  int // image number, for an image message
	kind lineKind
	at   time.Time

	ref    client.MsgRef // the message on the wire, for read receipts
	readAt time.Time     // mine: when the peer read it (zero: not yet)
}

// readMark is the latest read receipt from a peer.
type readMark struct {
	ref client.MsgRef
	at  time.Time
}

type phase int

const (
	phLogin phase = iota
	phWorking
	phChat
)

// Model is the Bubble Tea model.
type Model struct {
	cfg   Config
	phase phase
	w, h  int

	id, pw   textinput.Model
	focusPW  bool
	loginErr string

	c        *client.Client
	input    textinput.Model
	compact  bool
	active   string
	lines    []line
	online   []string
	pubs     map[string][]byte
	unread   map[string]int
	requests map[string]bool
	reqOrder []string // requesters, oldest first
	lastPeer string   // most recent chat partner, for Ctrl+R
	hidden   bool     // Esc: screen blanked
	hiddenN  int      // messages received while hidden
	noEmoji  bool     // /emoji off: send :shortcodes: as typed
	noRead   bool     // /read off: send no read receipts
	blocked  map[string]bool
	scroll   int
	quitting bool

	images    map[int]*img
	nextImg   int
	attached  map[int]bool   // images waiting in the input as [Image #n]
	transfers map[string]int // incoming transfer (peer, id) -> image number
	tmp       *tempDir

	lastIn map[string]client.MsgRef // latest message shown from each peer
	acked  map[string]client.MsgRef // what we last told each peer we read
	readUp map[string]readMark      // each peer's latest receipt to us
}

// New builds the model.
func New(cfg Config) Model {
	id := textinput.New()
	id.Placeholder = "id (a-z 0-9 _ -)"
	id.CharLimit = 32
	id.Focus()
	pw := textinput.New()
	pw.Placeholder = fmt.Sprintf("password (min %d chars)", identity.MinPasswordLen)
	pw.EchoMode = textinput.EchoPassword
	pw.EchoCharacter = '•'
	in := textinput.New()
	in.Placeholder = "message or /help"
	in.CharLimit = 4096
	in.Prompt = "> "
	return Model{cfg: cfg, id: id, pw: pw, input: in, compact: cfg.Compact,
		pubs: map[string][]byte{}, unread: map[string]int{}, requests: map[string]bool{}, blocked: map[string]bool{},
		images: map[int]*img{}, attached: map[int]bool{}, transfers: map[string]int{}, tmp: &tempDir{},
		lastIn: map[string]client.MsgRef{}, acked: map[string]client.MsgRef{}, readUp: map[string]readMark{}}
}

type loggedInMsg struct{ c *client.Client }
type loginErrMsg struct{ err error }
type eventMsg struct{ ev client.Event }
type closedMsg struct{}

func (m Model) Init() tea.Cmd { return textinput.Blink }

func doLogin(cfg Config, id, pw string) tea.Cmd {
	return func() tea.Msg {
		me, err := identity.DeriveWith(id, pw, cfg.KDF)
		if err != nil {
			return loginErrMsg{err}
		}
		c, err := client.Connect(cfg.Server, me, cfg.Servers, cfg.Peers)
		if err != nil {
			return loginErrMsg{err}
		}
		return loggedInMsg{c}
	}
}

func listen(c *client.Client) tea.Cmd {
	return func() tea.Msg {
		ev, ok := <-c.Events()
		if !ok {
			return closedMsg{}
		}
		return eventMsg{ev}
	}
}

func (m Model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.w, m.h = msg.Width, msg.Height
		return m, nil
	case tea.KeyMsg:
		if msg.Type == tea.KeyCtrlC {
			return m.quit()
		}
	}
	switch m.phase {
	case phLogin, phWorking:
		return m.updateLogin(msg)
	default:
		next, cmd := m.updateChat(msg)
		if nm, ok := next.(Model); ok && !nm.quitting {
			nm.ackVisible()
			return nm, cmd
		}
		return next, cmd
	}
}

// ackVisible sends a read receipt for every conversation on screen with
// messages we have not acknowledged yet: the active one in panel mode, all
// of them in compact mode, none while the screen is hidden.
func (m *Model) ackVisible() {
	if m.hidden || m.noRead || m.c == nil {
		return
	}
	for peer, ref := range m.lastIn {
		if !m.compact && peer != m.active || m.acked[peer] == ref {
			continue
		}
		m.acked[peer] = ref
		m.c.MarkRead(peer, ref) // fails only if the chat is gone; nothing to tell then
	}
}

// onRead records a peer's receipt on our messages it covers.
func (m *Model) onRead(peer string, ref client.MsgRef, at time.Time) {
	m.readUp[peer] = readMark{ref, at}
	for i := range m.lines {
		m.applyRead(&m.lines[i])
	}
}

// applyRead marks one of our lines read if the peer's latest receipt covers it.
func (m *Model) applyRead(l *line) {
	r, ok := m.readUp[l.peer]
	if !ok || !l.mine || !l.readAt.IsZero() || l.ref.Session == "" ||
		l.ref.Session != r.ref.Session || l.ref.N > r.ref.N {
		return
	}
	l.readAt = r.at
}

func (m Model) quit() (tea.Model, tea.Cmd) {
	m.quitting = true
	m.tmp.remove()
	if m.c != nil {
		m.c.Close()
	}
	return m, tea.Quit
}

func (m Model) updateLogin(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case loggedInMsg:
		m.c = msg.c
		m.phase = phChat
		m.pw.SetValue("") // drop the password from memory we control
		m.input.Focus()
		me := m.c.Me
		m.sys("", "logged in as "+identity.Tag(me.ID, me.Pub))
		m.sys("", "your fingerprint: "+identity.PrettyFP(me.Pub))
		sfp := identity.PrettyFP(m.c.ServerPub)
		if m.c.ServerFirstSeen {
			m.sys("", "first connection to "+m.cfg.Server+": server key pinned "+sfp)
		} else {
			m.sys("", "server key matches the pinned key "+sfp[:19]+"…")
		}
		if m.cfg.StoreNotice != "" {
			m.sys("", m.cfg.StoreNotice)
		}
		m.sys("", "type /help for commands. /chat <id> to start a chat.")
		return m, tea.Batch(listen(m.c), textinput.Blink)
	case loginErrMsg:
		m.phase = phLogin
		m.loginErr = msg.err.Error()
		return m, nil
	case tea.KeyMsg:
		if m.phase == phWorking {
			return m, nil
		}
		switch msg.Type {
		case tea.KeyTab, tea.KeyShiftTab, tea.KeyUp, tea.KeyDown:
			m.focusPW = !m.focusPW
		case tea.KeyEnter:
			if !m.focusPW {
				m.focusPW = true
			} else {
				id, pw := strings.TrimSpace(m.id.Value()), m.pw.Value()
				if err := identity.ValidateID(id); err != nil {
					m.loginErr = err.Error()
					return m, nil
				}
				if err := identity.ValidatePassword(pw); err != nil {
					m.loginErr = err.Error()
					return m, nil
				}
				m.loginErr = ""
				m.phase = phWorking
				return m, doLogin(m.cfg, id, pw)
			}
		}
		if m.focusPW {
			m.id.Blur()
			m.pw.Focus()
		} else {
			m.pw.Blur()
			m.id.Focus()
		}
	}
	var c1, c2 tea.Cmd
	m.id, c1 = m.id.Update(msg)
	m.pw, c2 = m.pw.Update(msg)
	return m, tea.Batch(c1, c2)
}

func (m *Model) add(l line) {
	l.at = time.Now()
	m.lines = append(m.lines, l)
	if len(m.lines) > 5000 {
		m.lines = m.lines[len(m.lines)-5000:]
	}
	if l.peer != "" && l.peer != m.active {
		m.unread[l.peer]++
	}
}

func (m *Model) sys(peer, text string)  { m.add(line{peer: peer, text: text, kind: lkSys}) }
func (m *Model) warn(peer, text string) { m.add(line{peer: peer, text: text, kind: lkWarn}) }

// latestRequest is the most recent chat request still waiting for an answer.
func (m Model) latestRequest() string {
	for i := len(m.reqOrder) - 1; i >= 0; i-- {
		if m.requests[m.reqOrder[i]] {
			return m.reqOrder[i]
		}
	}
	return ""
}

func (m *Model) dropRequest(peer string) {
	delete(m.requests, peer)
	out := m.reqOrder[:0]
	for _, p := range m.reqOrder {
		if p != peer {
			out = append(out, p)
		}
	}
	m.reqOrder = out
}

func (m *Model) setActive(peer string) {
	m.active = peer
	delete(m.unread, peer)
	m.scroll = 0
}

func (m Model) tag(id string) string {
	if pub, ok := m.pubs[id]; ok {
		return identity.Tag(id, pub)
	}
	return id
}

func (m Model) updateChat(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case closedMsg:
		m.warn("", "disconnected from server. press Ctrl+C to exit.")
		return m, nil
	case eventMsg:
		m.handleEvent(msg.ev)
		return m, listen(m.c)
	case sentImageMsg:
		m.onSent(msg)
		return m, nil
	case clipImageMsg:
		f, err := client.NewImage("clipboard.png", msg.data)
		if err != nil {
			m.warn(m.active, "clipboard image: "+err.Error())
			return m, nil
		}
		m.attach(f)
		return m, nil
	case tea.KeyMsg:
		if msg.Type == tea.KeyEsc {
			m.hidden = !m.hidden
			m.hiddenN = 0
			return m, nil
		}
		if m.hidden { // ignore typing while hidden so nothing is sent by accident
			return m, nil
		}
		switch msg.Type {
		case tea.KeyCtrlL:
			m.compact = !m.compact
			return m, nil
		case tea.KeyCtrlU: // wipe the whole input line, wherever the cursor is
			m.input.SetValue("")
			return m, nil
		case tea.KeyCtrlV: // an image on the clipboard, else ordinary text
			return m, pasteImage
		case tea.KeyCtrlO:
			m.openImage("")
			return m, nil
		case tea.KeyRunes:
			if msg.Paste { // a file dropped onto the terminal arrives as its path
				if p := pastedImagePath(string(msg.Runes)); p != "" {
					f, err := readImage(p)
					if err != nil {
						m.warn(m.active, err.Error())
						return m, nil
					}
					m.attach(f)
					return m, nil
				}
			}
		case tea.KeyCtrlR:
			if m.lastPeer == "" {
				m.sys(m.active, "no recent chat to reconnect to")
				return m, nil
			}
			if m.c.HasSession(m.lastPeer) {
				m.setActive(m.lastPeer)
				return m, nil
			}
			return m.submit("/chat " + m.lastPeer)
		case tea.KeyCtrlY:
			return m.submit("/accept")
		case tea.KeyCtrlX:
			return m.submit("/reject")
		case tea.KeyTab:
			if m.completeEmoji() {
				return m, nil
			}
			m.cycle(1)
			return m, nil
		case tea.KeyCtrlN:
			m.cycle(1)
			return m, nil
		case tea.KeyShiftTab, tea.KeyCtrlP:
			m.cycle(-1)
			return m, nil
		case tea.KeyUp:
			m.scrollBy(1)
			return m, nil
		case tea.KeyDown:
			m.scrollBy(-1)
			return m, nil
		case tea.KeyPgUp:
			_, n := m.convRows()
			m.scrollBy(max(n-1, 1))
			return m, nil
		case tea.KeyPgDown:
			_, n := m.convRows()
			m.scrollBy(-max(n-1, 1))
			return m, nil
		case tea.KeyEnter:
			text := m.input.Value()
			m.input.SetValue("")
			if strings.TrimSpace(text) == "" {
				return m, nil
			}
			return m.submit(text)
		}
	}
	var cmd tea.Cmd
	m.input, cmd = m.input.Update(msg)
	return m, cmd
}

// peersList is everyone shown in the side list: online users plus anyone we
// have lines with.
func (m Model) peersList() []string {
	seen := map[string]bool{}
	var out []string
	for _, id := range m.online {
		if id != m.c.Me.ID && !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	for _, l := range m.lines {
		if l.peer != "" && !seen[l.peer] {
			seen[l.peer] = true
			out = append(out, l.peer)
		}
	}
	sort.Strings(out)
	return out
}

func (m *Model) cycle(d int) {
	list := m.peersList()
	if len(list) == 0 {
		return
	}
	i := -1
	for j, p := range list {
		if p == m.active {
			i = j
		}
	}
	i = ((i+d)%len(list) + len(list)) % len(list)
	m.setActive(list[i])
}

func (m *Model) handleEvent(ev client.Event) {
	switch ev.Kind {
	case client.EvWho:
		m.online = m.online[:0]
		here := map[string]bool{}
		for _, u := range ev.Users {
			m.online = append(m.online, u.ID)
			m.pubs[u.ID] = u.Pub
			here[u.ID] = true
		}
		for p := range m.requests {
			if !here[p] { // a request dies with its sender's connection
				m.dropRequest(p)
			}
		}
	case client.EvRequest:
		m.dropRequest(ev.Peer)
		m.requests[ev.Peer] = true
		m.reqOrder = append(m.reqOrder, ev.Peer)
		m.pubs[ev.Peer] = ev.PeerPub
		m.sys(ev.Peer, fmt.Sprintf("%s wants to chat. Ctrl+Y accept / Ctrl+X reject (or /accept %s, /reject %s)", m.tag(ev.Peer), ev.Peer, ev.Peer))
		if m.active == "" {
			m.setActive(ev.Peer)
		}
	case client.EvOpened:
		m.dropRequest(ev.Peer)
		m.lastPeer = ev.Peer
		m.pubs[ev.Peer] = ev.PeerPub
		m.sys(ev.Peer, "end-to-end encrypted chat with "+m.tag(ev.Peer)+" opened")
		if m.active == "" {
			m.setActive(ev.Peer)
		}
	case client.EvMessage:
		if m.hidden {
			m.hiddenN++
		}
		m.add(line{peer: ev.Peer, who: m.tag(ev.Peer), text: ev.Text, ref: ev.Ref})
		m.lastIn[ev.Peer] = ev.Ref
	case client.EvRead:
		m.onRead(ev.Peer, ev.Ref, ev.At)
	case client.EvClosed:
		m.abortTransfers(ev.Peer)
		m.sys(ev.Peer, ev.Text)
	case client.EvFileStart, client.EvFile, client.EvFileFailed:
		m.onFileEvent(ev)
	case client.EvRejected:
		m.sys(ev.Peer, ev.Peer+" declined the chat")
	case client.EvKeyMismatch:
		m.blocked[ev.Peer] = true
		m.warn(ev.Peer, "!!! "+ev.Text)
	case client.EvInfo:
		m.sys(ev.Peer, ev.Text)
	case client.EvDisconnected:
		for _, p := range m.peersList() {
			m.abortTransfers(p)
		}
		m.warn("", ev.Text)
	}
}

const helpText = `commands:
  /chat <id>        ask <id> for an end-to-end encrypted chat
  /accept [id]      accept a chat request   /reject [id]  decline it
                    (without id: the most recent request)
  /to <id>          switch the current conversation (Tab / Ctrl+N / Ctrl+P too)
  @<id> <message>   send one message to <id> without switching
  /who              list online users
  /fp [id]          show your full fingerprint, or <id>'s, to compare in person
  /trust <id>       accept <id>'s NEW key after a key-change warning
  /emoji [on|off]   list :shortcodes: (e.g. :thinking: -> 🤔), or turn conversion on/off
  /read [on|off]    show, or turn on/off, telling peers when you have read their messages
  /img <path>       send an image (also: drop the file onto the terminal, or Ctrl+V)
  /open [n]         open image #n (default: the latest here) in the system viewer
  /save [n] [path]  save image #n (default: to Downloads)
  /clear [all]      wipe this conversation's history (or all) from the screen and memory
  /close [id]       end a chat            /quit  exit
keys: Tab completes an emoji while typing :code (otherwise switches chat)
      Esc hide/show the screen instantly
      Ctrl+U clear the whole input line
      Ctrl+V paste a clipboard image as [Image #n]; Ctrl+O open the latest image
      Ctrl+R reconnect to the most recent chat partner
      Ctrl+Y accept / Ctrl+X reject the most recent request
      Ctrl+L compact/panel view, Tab switch, Up/Down PgUp/PgDn scroll, Ctrl+C quit`

func (m Model) submit(text string) (tea.Model, tea.Cmd) {
	if !strings.HasPrefix(text, "/") {
		peer := m.active
		if strings.HasPrefix(text, "@") {
			parts := strings.SplitN(text[1:], " ", 2)
			if len(parts) < 2 || strings.TrimSpace(parts[1]) == "" {
				m.sys(m.active, "usage: @<id> <message>")
				return m, nil
			}
			peer, text = parts[0], parts[1]
		}
		text, imgs := m.takeAttachments(text)
		if peer == "" {
			for _, n := range imgs {
				delete(m.images, n)
			}
			m.sys("", "no conversation selected: /chat <id> first")
			return m, nil
		}
		var cmds []tea.Cmd
		for _, n := range imgs {
			cmds = append(cmds, m.sendImage(peer, n))
		}
		if text != "" {
			m.sendTo(peer, text)
		}
		return m, tea.Batch(cmds...)
	}
	m.takeAttachments("") // placeholders do not survive a command
	rest := ""
	if i := strings.IndexByte(text, ' '); i >= 0 {
		rest = strings.TrimSpace(text[i+1:])
	}
	f := strings.Fields(text)
	cmd, arg := f[0], ""
	if len(f) > 1 {
		arg = f[1]
	}
	target := arg
	if target == "" {
		target = m.active
	}
	report := func(err error) {
		if err != nil {
			m.warn(target, err.Error())
		}
	}
	switch cmd {
	case "/quit", "/exit":
		return m.quit()
	case "/help":
		for _, l := range strings.Split(helpText, "\n") {
			m.sys(m.active, l)
		}
	case "/who":
		var tags []string
		for _, id := range m.online {
			t := m.tag(id)
			if id == m.c.Me.ID {
				t += " (you)"
			}
			tags = append(tags, t)
		}
		m.sys(m.active, "online: "+strings.Join(tags, ", "))
	case "/chat":
		if arg == "" {
			m.sys(m.active, "usage: /chat <id>")
			break
		}
		if err := m.c.Chat(arg); err != nil {
			report(err)
			break
		}
		m.setActive(arg)
		m.lastPeer = arg
		if !m.c.HasSession(arg) {
			m.sys(arg, "chat request sent to "+m.tag(arg)+", waiting…")
		}
	case "/accept":
		if arg == "" {
			if target = m.latestRequest(); target == "" {
				m.sys(m.active, "no pending chat request")
				break
			}
		}
		if err := m.c.Accept(target); err != nil {
			report(err)
			break
		}
		m.dropRequest(target)
		m.setActive(target)
	case "/reject":
		if arg == "" {
			if target = m.latestRequest(); target == "" {
				m.sys(m.active, "no pending chat request")
				break
			}
		}
		m.dropRequest(target)
		if err := m.c.Reject(target); err != nil {
			report(err)
			break
		}
		m.sys(target, "declined "+target+"'s chat request")
	case "/img", "/image":
		if rest == "" {
			m.sys(m.active, "usage: /img <path>  (or drop the file onto the terminal, or Ctrl+V a copied image)")
			break
		}
		if m.active == "" {
			m.sys("", "no conversation selected: /chat <id> first")
			break
		}
		p := rest
		if dropped := pastedImagePath(rest); dropped != "" {
			p = dropped // quoted or escaped like a dropped file
		}
		f, err := readImage(p)
		if err != nil {
			m.warn(m.active, err.Error())
			break
		}
		n := m.newImage(m.active, true, f, imgSending)
		return m, m.sendImage(m.active, n)
	case "/open":
		m.openImage(arg)
	case "/save":
		m.saveImage(rest)
	case "/clear":
		if arg == "all" {
			m.lines = nil
			m.unread = map[string]int{}
			m.dropImages("")
		} else {
			if m.active != "" {
				m.dropImages(m.active)
			}
			kept := m.lines[:0]
			for _, l := range m.lines {
				if l.peer != m.active || m.active == "" && l.peer != "" {
					kept = append(kept, l)
				}
			}
			m.lines = kept
		}
		m.scroll = 0
	case "/read":
		switch arg {
		case "on":
			m.noRead = false
			m.sys(m.active, "read receipts on: peers see when you have read their messages")
		case "off":
			m.noRead = true
			m.sys(m.active, "read receipts off: peers no longer see when you read their messages (you still see theirs)")
		default:
			state := "on"
			if m.noRead {
				state = "off"
			}
			m.sys(m.active, "read receipts are "+state+" (/read on, /read off)")
		}
	case "/emoji":
		switch arg {
		case "on":
			m.noEmoji = false
			m.sys(m.active, "emoji shortcodes on: :thinking: is sent as "+emoji.Replace(":thinking:"))
		case "off":
			m.noEmoji = true
			m.sys(m.active, "emoji shortcodes off: text is sent as typed")
		default:
			var row []string
			for _, c := range emoji.Codes() {
				e, _ := emoji.Lookup(c)
				row = append(row, e+" :"+c+":")
				if len(row) == 4 {
					m.sys(m.active, strings.Join(row, "  "))
					row = nil
				}
			}
			if len(row) > 0 {
				m.sys(m.active, strings.Join(row, "  "))
			}
			m.sys(m.active, "/emoji off to send shortcodes as typed, /emoji on to convert again")
		}
	case "/to":
		if arg == "" {
			m.sys(m.active, "usage: /to <id>")
			break
		}
		m.setActive(arg)
	case "/close":
		if err := m.c.CloseChat(target); err != nil {
			report(err)
			break
		}
		m.sys(target, "chat with "+target+" closed")
	case "/fp":
		if arg == "" {
			m.sys(m.active, "you  "+identity.Tag(m.c.Me.ID, m.c.Me.Pub)+"  "+identity.PrettyFP(m.c.Me.Pub))
			break
		}
		pub, trusted, ok := m.c.PeerKey(arg)
		if !ok {
			m.sys(m.active, "unknown user "+arg)
			break
		}
		state := "trusted"
		if !trusted {
			state = "NOT trusted (key changed or never chatted)"
		}
		m.sys(m.active, fmt.Sprintf("%s  %s  [%s]", identity.Tag(arg, pub), identity.PrettyFP(pub), state))
	case "/trust":
		if arg == "" {
			m.sys(m.active, "usage: /trust <id>")
			break
		}
		if err := m.c.Trust(arg); err != nil {
			report(err)
			break
		}
		delete(m.blocked, arg)
		m.sys(arg, "now trusting the new key for "+m.tag(arg))
	default:
		m.sys(m.active, "unknown command "+cmd+" (try /help)")
	}
	return m, nil
}

const maxSuggestions = 8

// emojiSuggestions finds an unfinished ":code" just before the cursor.
func (m Model) emojiSuggestions() (codes []string, start, pos int) {
	if m.noEmoji {
		return nil, 0, 0
	}
	val := []rune(m.input.Value())
	pos = m.input.Position()
	code, start, ok := emoji.Partial(val, pos)
	if !ok {
		return nil, 0, 0
	}
	return emoji.Complete(code, maxSuggestions), start, pos
}

// emojiPreview renders the suggestion row, or "" when there is none.
func (m Model) emojiPreview() string {
	codes, _, _ := m.emojiSuggestions()
	if len(codes) == 0 {
		return ""
	}
	var parts []string
	for i, c := range codes {
		e, _ := emoji.Lookup(c)
		item := e + " :" + c + ":"
		if i == 0 {
			item = stSel.Render(item)
		}
		parts = append(parts, item)
	}
	out := strings.Join(parts, "  ") + stSys.Render("  Tab")
	// keep it on one row
	for lipgloss.Width(out) > m.w && len(parts) > 1 {
		parts = parts[:len(parts)-1]
		out = strings.Join(parts, "  ") + stSys.Render("  Tab")
	}
	return out
}

// completeEmoji replaces the unfinished ":code" with the first suggestion.
func (m *Model) completeEmoji() bool {
	codes, start, pos := m.emojiSuggestions()
	if len(codes) == 0 {
		return false
	}
	e, _ := emoji.Lookup(codes[0])
	val := []rune(m.input.Value())
	out := append(append(append([]rune{}, val[:start]...), []rune(e)...), val[pos:]...)
	m.input.SetValue(string(out))
	m.input.SetCursor(start + len([]rune(e)))
	return true
}

func (m *Model) sendTo(peer, text string) {
	if !m.noEmoji {
		text = emoji.Replace(text)
	}
	ref, err := m.c.SendText(peer, text)
	if err != nil {
		m.warn(peer, err.Error())
		return
	}
	m.add(line{peer: peer, who: identity.Tag(m.c.Me.ID, m.c.Me.Pub), mine: true, text: text, ref: ref})
}

// ---- rendering ----

func (m Model) View() string {
	if m.quitting {
		return ""
	}
	if m.w == 0 {
		return "starting…"
	}
	switch m.phase {
	case phLogin, phWorking:
		return m.viewLogin()
	}
	if m.hidden {
		return m.viewHidden()
	}
	if m.compact {
		return m.viewCompact()
	}
	return m.viewPanel()
}

func (m Model) viewLogin() string {
	var b strings.Builder
	b.WriteString(stTitle.Render("acquiesce") + "  " + stSys.Render("server "+m.cfg.Server) + "\n\n")
	b.WriteString("  id       " + m.id.View() + "\n")
	b.WriteString("  password " + m.pw.View() + "\n\n")
	if m.phase == phWorking {
		b.WriteString(stSys.Render("  deriving key and connecting…") + "\n")
	} else if m.loginErr != "" {
		b.WriteString(stWarn.Render("  "+m.loginErr) + "\n")
	}
	b.WriteString(stSys.Render("\n  Nothing is stored: your key is derived from id+password.\n" +
		"  The same id+password always gives the same identity; a typo gives a different one.\n" +
		"  Enter: next/login  Tab: switch field  Ctrl+C: quit"))
	return b.String()
}

func (m Model) renderLine(l line, prefix bool) string {
	var s string
	switch l.kind {
	case lkSys:
		s = stSys.Render("* " + l.text)
	case lkWarn:
		s = stWarn.Render(l.text)
	default:
		who := stPeer.Render(l.who)
		if l.mine {
			who = stMe.Render(l.who)
		}
		text := l.text
		if l.img > 0 {
			text = m.renderImage(l.img)
		}
		s = stSys.Render(l.at.Format("[15:04]")) + " " + who + ": " + text
	}
	if prefix && l.peer != "" {
		s = stSys.Render("["+l.peer+"] ") + s
	}
	return s
}

func wrap(s string, w int) []string {
	if w < 10 {
		w = 10
	}
	return strings.Split(lipgloss.NewStyle().Width(w).Render(s), "\n")
}

const sideW = 24

// convRows renders the lines visible in the current view (all lines in
// compact mode, the active conversation in panel mode) into wrapped rows,
// and returns them with the number of rows the view can show.
func (m Model) convRows() ([]string, int) {
	var ls []line
	prefix := false
	width, height := m.w, m.h-1
	if m.compact && m.emojiPreview() != "" {
		height-- // the preview takes the row above the input
	}
	if m.compact {
		peers := map[string]bool{}
		for _, l := range m.lines {
			if l.peer != "" {
				peers[l.peer] = true
			}
		}
		ls, prefix = m.lines, len(peers) > 1
	} else {
		for _, l := range m.lines {
			if l.peer == m.active || l.peer == "" {
				ls = append(ls, l)
			}
		}
		width, height = m.w-sideW-2, m.h-3 // side list; title, separator, input
	}
	// "read [hh:mm]" goes under the latest of our messages each peer has read.
	lastRead := map[string]int{}
	for i, l := range ls {
		if l.mine && !l.readAt.IsZero() {
			lastRead[l.peer] = i
		}
	}
	var rows []string
	for i, l := range ls {
		rows = append(rows, wrap(m.renderLine(l, prefix), width)...)
		if j, ok := lastRead[l.peer]; ok && j == i {
			r := stSys.Render("read " + l.readAt.Format("[15:04]"))
			if prefix {
				r = stSys.Render("["+l.peer+"] ") + r
			}
			rows = append(rows, r)
		}
	}
	return rows, max(height, 1)
}

// scrollBy moves the view d rows up (negative: down), staying in range.
func (m *Model) scrollBy(d int) {
	rows, n := m.convRows()
	m.scroll = min(max(m.scroll+d, 0), max(len(rows)-n, 0))
}

// window returns the n rows ending `scroll` rows above the bottom.
func (m Model) window(rows []string, n int) []string {
	end := len(rows) - min(m.scroll, max(len(rows)-n, 0))
	out := rows[max(end-n, 0):end]
	for len(out) < n {
		out = append([]string{""}, out...)
	}
	return out
}

func (m Model) prompt() string {
	if m.active == "" {
		return "> "
	}
	return "(to " + m.tag(m.active) + ") > "
}

func (m Model) viewHidden() string {
	status := "Esc"
	if m.hiddenN > 0 {
		status = fmt.Sprintf("Esc · %d new", m.hiddenN)
	}
	return strings.Repeat("\n", max(m.h-1, 0)) + stSys.Render(status)
}

func (m Model) viewCompact() string {
	rows := m.window(m.convRows())
	in := m.input
	in.Prompt = m.prompt()
	in.Width = m.w - lipgloss.Width(in.Prompt) - 1
	if p := m.emojiPreview(); p != "" {
		rows = append(rows, p)
	}
	return strings.Join(rows, "\n") + "\n" + in.View()
}

func (m Model) viewPanel() string {
	bodyH := m.h - 3 // title, separator, input

	// side list
	var side []string
	side = append(side, stSys.Render("online"))
	for _, p := range m.peersList() {
		mark := " "
		switch {
		case m.blocked[p]:
			mark = "!"
		case m.requests[p]:
			mark = "?"
		case m.c.HasSession(p):
			mark = "●"
		}
		label := fmt.Sprintf("%s %s", mark, m.tag(p))
		if n := m.unread[p]; n > 0 {
			label += fmt.Sprintf(" (%d)", n)
		}
		if lipgloss.Width(label) > sideW-1 {
			label = label[:sideW-2] + "…"
		}
		if p == m.active {
			label = stSel.Render(label)
		}
		side = append(side, label)
	}
	for len(side) < bodyH {
		side = append(side, "")
	}
	side = side[:bodyH]
	left := stBorder.Width(sideW).Height(bodyH).Render(strings.Join(side, "\n"))

	right := strings.Join(m.window(m.convRows()), "\n")
	body := lipgloss.JoinHorizontal(lipgloss.Top, left, " "+strings.ReplaceAll(right, "\n", "\n "))

	title := stTitle.Render("acquiesce") + " " + stSys.Render(fmt.Sprintf("%s · %s · Tab switch · Ctrl+L compact · /help",
		identity.Tag(m.c.Me.ID, m.c.Me.Pub), m.cfg.Server))
	in := m.input
	in.Prompt = m.prompt()
	in.Width = m.w - lipgloss.Width(in.Prompt) - 1
	sep := stSys.Render(strings.Repeat("─", m.w))
	if p := m.emojiPreview(); p != "" {
		sep = p // the preview takes the separator row
	}
	return title + "\n" + body + "\n" + sep + "\n" + in.View()
}

// Run starts the program.
func Run(cfg Config) error {
	m := New(cfg)
	defer m.tmp.remove() // also when the program ends some other way
	_, err := tea.NewProgram(m, tea.WithAltScreen()).Run()
	return err
}
