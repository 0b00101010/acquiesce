package tui

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/0b00101010/acquiesce/internal/client"
)

// clipboardImage returns the image on the system clipboard, or nil when
// there is none (or no way to read it on this system).
func clipboardImage() []byte {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	run := func(name string, args ...string) []byte {
		out, err := exec.CommandContext(ctx, name, args...).Output()
		if err != nil {
			return nil
		}
		return out
	}
	var data []byte
	switch runtime.GOOS {
	case "darwin":
		// prints «data PNGf89504E47…»
		out := string(run("osascript", "-e", "the clipboard as «class PNGf»"))
		if i := strings.Index(out, "«data PNGf"); i >= 0 {
			h := out[i+len("«data PNGf"):]
			if j := strings.Index(h, "»"); j >= 0 {
				data, _ = hex.DecodeString(h[:j])
			}
		}
	case "windows":
		const ps = `Add-Type -AssemblyName System.Windows.Forms,System.Drawing;` +
			`$i=[System.Windows.Forms.Clipboard]::GetImage();` +
			`if($i){$m=New-Object System.IO.MemoryStream;$i.Save($m,[System.Drawing.Imaging.ImageFormat]::Png);` +
			`[Convert]::ToBase64String($m.ToArray())}`
		out := bytes.TrimSpace(run("powershell", "-NoProfile", "-NonInteractive", "-STA", "-Command", ps))
		data, _ = base64.StdEncoding.DecodeString(string(out))
	default:
		if os.Getenv("WAYLAND_DISPLAY") != "" {
			data = run("wl-paste", "--no-newline", "--type", "image/png")
		}
		if data == nil && os.Getenv("DISPLAY") != "" {
			data = run("xclip", "-selection", "clipboard", "-t", "image/png", "-o")
		}
	}
	if client.SniffImage(data) == "" {
		return nil
	}
	return data
}

// openFile shows path in the system's default viewer.
func openFile(path string) error {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		cmd = exec.Command("open", path)
	case "windows":
		cmd = exec.Command("rundll32.exe", "url.dll,FileProtocolHandler", path)
	default:
		cmd = exec.Command("xdg-open", path)
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	go cmd.Wait() // some openers only return when the viewer closes
	return nil
}

var imageExts = map[string]bool{".png": true, ".jpg": true, ".jpeg": true, ".gif": true, ".webp": true, ".bmp": true}

// pastedImagePath recognizes a file dropped onto the terminal, which arrives
// as a pasted path: quoted ('…' or "…"), shell-escaped (my\ pic.png) or as a
// file:// URL depending on the terminal. It returns the path if it names an
// existing file with an image extension, else "".
func pastedImagePath(s string) string {
	s = strings.TrimSpace(s)
	if len(s) >= 2 && (s[0] == '\'' || s[0] == '"') && s[len(s)-1] == s[0] {
		s = s[1 : len(s)-1]
	} else if runtime.GOOS != "windows" && strings.Contains(s, `\`) {
		var b strings.Builder
		for i := 0; i < len(s); i++ {
			if s[i] == '\\' && i+1 < len(s) {
				i++
			}
			b.WriteByte(s[i])
		}
		s = b.String()
	}
	if strings.HasPrefix(s, "file://") {
		u, err := url.Parse(s)
		if err != nil {
			return ""
		}
		s = u.Path
		if runtime.GOOS == "windows" {
			s = strings.TrimPrefix(s, "/")
		}
	}
	if strings.ContainsAny(s, "\n\r") || !imageExts[strings.ToLower(filepath.Ext(s))] {
		return ""
	}
	if st, err := os.Stat(s); err != nil || !st.Mode().IsRegular() {
		return ""
	}
	return s
}

// readImage loads an image file for sending.
func readImage(path string) (*client.File, error) {
	if strings.HasPrefix(path, "~/") {
		if home, err := os.UserHomeDir(); err == nil {
			path = filepath.Join(home, path[2:])
		}
	}
	st, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, errors.New(path + " is not a file")
	}
	if st.Size() > client.MaxImage {
		return nil, errors.New("image too large: " + client.HumanSize(int(st.Size())) + " (max " + client.HumanSize(client.MaxImage) + ")")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return client.NewImage(filepath.Base(path), data)
}

// defaultSaveDir is ~/Downloads if it exists, else the working directory.
func defaultSaveDir() string {
	if home, err := os.UserHomeDir(); err == nil {
		d := filepath.Join(home, "Downloads")
		if st, err := os.Stat(d); err == nil && st.IsDir() {
			return d
		}
	}
	return "."
}

// writeNew writes data to path without replacing anything: if path exists,
// " (1)", " (2)"… is added before the extension. It returns the path used.
func writeNew(path string, data []byte) (string, error) {
	ext := filepath.Ext(path)
	base := strings.TrimSuffix(path, ext)
	for i := 0; i < 1000; i++ {
		p := path
		if i > 0 {
			p = base + " (" + strconv.Itoa(i) + ")" + ext
		}
		f, err := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if errors.Is(err, os.ErrExist) {
			continue
		}
		if err != nil {
			return "", err
		}
		_, err = f.Write(data)
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			os.Remove(p)
			return "", err
		}
		return p, nil
	}
	return "", errors.New("too many files named " + filepath.Base(path))
}
