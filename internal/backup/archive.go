package backup

import (
	"archive/tar"
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/user"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"filippo.io/age"
)

// Archive layout (a tar stream, encrypted with age):
//
//	database.dump                  pg_dump --format=custom
//	files/<absolute path>          configuration and state directories
//	directory/<controller>.tar.bz2 samba-tool domain backup offline
//	manifest.json                  last: what precedes, with SHA-256
const (
	ManifestName  = "manifest.json"
	DatabaseName  = "database.dump"
	filesPrefix   = "files/"
	directoryDir  = "directory/"
	FormatVersion = 1
	archivePrefix = "libreds-backup-"
	archiveSuffix = ".tar.age"
	ageHeader     = "age-encryption.org/v1\n"
)

// Part is a member of the archive.
type Part struct {
	Name   string `json:"name"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}

// FileEntry is a file of the configuration or state directories.
type FileEntry struct {
	Path   string `json:"path"`
	Mode   string `json:"mode"`
	Size   int64  `json:"size,omitempty"`
	SHA256 string `json:"sha256,omitempty"`
	Owner  string `json:"owner,omitempty"`
	Group  string `json:"group,omitempty"`
	Link   string `json:"link,omitempty"`
	Dir    bool   `json:"dir,omitempty"`
}

// DirectoryPart is the directory's backup.
type DirectoryPart struct {
	Part
	Controller string `json:"controller"`
}

// Manifest describes an archive.
type Manifest struct {
	Format        int            `json:"format"`
	Product       string         `json:"product"`
	Version       string         `json:"version"`
	SchemaVersion int            `json:"schema_version"`
	RunID         int64          `json:"run_id"`
	CreatedAt     time.Time      `json:"created_at"`
	Host          string         `json:"host"`
	ConfigDir     string         `json:"config_dir"`
	DataDir       string         `json:"data_dir"`
	Database      Part           `json:"database"`
	Files         []FileEntry    `json:"files"`
	Directory     *DirectoryPart `json:"directory,omitempty"`
}

// ArchiveName is the file name of an archive made at t.
func ArchiveName(t time.Time) string {
	return archivePrefix + t.UTC().Format("20060102T150405Z") + archiveSuffix
}

// ArchiveTime parses an archive's file name; ok is false for other files.
func ArchiveTime(name string) (time.Time, bool) {
	if !strings.HasPrefix(name, archivePrefix) || !strings.HasSuffix(name, archiveSuffix) {
		return time.Time{}, false
	}
	t, err := time.Parse("20060102T150405Z", strings.TrimSuffix(strings.TrimPrefix(name, archivePrefix), archiveSuffix))
	return t, err == nil
}

// hashWriter counts and hashes what goes through.
type hashWriter struct {
	w io.Writer
	h hashState
	n int64
}

type hashState interface {
	io.Writer
	Sum([]byte) []byte
}

func newHashWriter(w io.Writer) *hashWriter { return &hashWriter{w: w, h: sha256.New()} }

func (hw *hashWriter) Write(p []byte) (int, error) {
	n, err := hw.w.Write(p)
	_, _ = hw.h.Write(p[:n]) // a hash never fails.
	hw.n += int64(n)
	return n, err //nolint:wrapcheck // transparent writer.
}

func (hw *hashWriter) sum() string { return hex.EncodeToString(hw.h.Sum(nil)) }

// archiveWriter writes the tar stream of an archive.
type archiveWriter struct {
	tw *tar.Writer
	m  Manifest
	// warnings are files that could not be read.
	warnings []string
}

func (a *archiveWriter) addFile(name, src string) (Part, error) {
	f, err := os.Open(src) //nolint:gosec // staging file of this run.
	if err != nil {
		return Part{}, fmt.Errorf("open %s: %w", src, err)
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return Part{}, fmt.Errorf("stat %s: %w", src, err)
	}
	hdr := &tar.Header{Name: name, Mode: 0o600, Size: st.Size(), ModTime: st.ModTime(), Typeflag: tar.TypeReg, Format: tar.FormatPAX}
	if err := a.tw.WriteHeader(hdr); err != nil {
		return Part{}, fmt.Errorf("archive %s: %w", name, err)
	}
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(a.tw, h), f)
	if err != nil {
		return Part{}, fmt.Errorf("archive %s: %w", name, err)
	}
	if n != st.Size() {
		return Part{}, fmt.Errorf("archive %s: size changed while reading", name)
	}
	return Part{Name: name, Size: n, SHA256: hex.EncodeToString(h.Sum(nil))}, nil
}

func ownerNames(info fs.FileInfo) (string, string) {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return "", ""
	}
	var u, g string
	if x, err := user.LookupId(strconv.FormatUint(uint64(st.Uid), 10)); err == nil {
		u = x.Username
	}
	if x, err := user.LookupGroupId(strconv.FormatUint(uint64(st.Gid), 10)); err == nil {
		g = x.Name
	}
	return u, g
}

// addTree archives a directory, skipping the sub-directories in skip
// (absolute paths). Unreadable files are reported, not fatal.
func (a *archiveWriter) addTree(root string, skip []string) error {
	root = filepath.Clean(root)
	return filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error { //nolint:wrapcheck // walk errors are wrapped below.
		if err != nil {
			if p == root {
				return fmt.Errorf("read %s: %w", root, err)
			}
			a.warnings = append(a.warnings, fmt.Sprintf("%s : %v", p, err))
			if d != nil && d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		for _, sk := range skip {
			if p == sk {
				return fs.SkipDir
			}
		}
		info, err := d.Info()
		if err != nil {
			a.warnings = append(a.warnings, fmt.Sprintf("%s : %v", p, err))
			return nil
		}
		owner, group := ownerNames(info)
		name := filesPrefix + strings.TrimPrefix(filepath.ToSlash(p), "/")
		e := FileEntry{Path: p, Mode: fmt.Sprintf("%04o", info.Mode().Perm()), Owner: owner, Group: group}
		hdr := &tar.Header{Name: name, Mode: int64(info.Mode().Perm()), ModTime: info.ModTime(), Uname: owner, Gname: group, Format: tar.FormatPAX}
		switch {
		case d.IsDir():
			e.Dir = true
			hdr.Typeflag, hdr.Name = tar.TypeDir, name+"/"
			if err := a.tw.WriteHeader(hdr); err != nil {
				return fmt.Errorf("archive %s: %w", p, err)
			}
		case info.Mode()&fs.ModeSymlink != 0:
			link, err := os.Readlink(p)
			if err != nil {
				a.warnings = append(a.warnings, fmt.Sprintf("%s : %v", p, err))
				return nil
			}
			e.Link = link
			hdr.Typeflag, hdr.Linkname = tar.TypeSymlink, link
			if err := a.tw.WriteHeader(hdr); err != nil {
				return fmt.Errorf("archive %s: %w", p, err)
			}
		case info.Mode().IsRegular():
			f, err := os.Open(p) //nolint:gosec // walking the configured directories.
			if err != nil {
				a.warnings = append(a.warnings, fmt.Sprintf("%s : %v", p, err))
				return nil
			}
			defer f.Close()
			data, err := io.ReadAll(io.LimitReader(f, 256<<20))
			if err != nil {
				a.warnings = append(a.warnings, fmt.Sprintf("%s : %v", p, err))
				return nil
			}
			hdr.Typeflag, hdr.Size = tar.TypeReg, int64(len(data))
			if err := a.tw.WriteHeader(hdr); err != nil {
				return fmt.Errorf("archive %s: %w", p, err)
			}
			if _, err := a.tw.Write(data); err != nil {
				return fmt.Errorf("archive %s: %w", p, err)
			}
			sum := sha256.Sum256(data)
			e.Size, e.SHA256 = int64(len(data)), hex.EncodeToString(sum[:])
		default:
			// Sockets, pipes: runtime state, rebuilt at start.
			return nil
		}
		a.m.Files = append(a.m.Files, e)
		return nil
	})
}

func (a *archiveWriter) finish() error {
	data, err := json.MarshalIndent(a.m, "", "  ")
	if err != nil {
		return fmt.Errorf("encode manifest: %w", err)
	}
	if err := a.tw.WriteHeader(&tar.Header{Name: ManifestName, Mode: 0o600, Size: int64(len(data)), ModTime: a.m.CreatedAt,
		Typeflag: tar.TypeReg, Format: tar.FormatPAX}); err != nil {
		return fmt.Errorf("archive manifest: %w", err)
	}
	if _, err := a.tw.Write(data); err != nil {
		return fmt.Errorf("archive manifest: %w", err)
	}
	return a.tw.Close() //nolint:wrapcheck // tar error.
}

// Encrypted reports whether r starts with an age header; the reader
// returned yields the same bytes.
func Encrypted(r io.Reader) (bool, io.Reader, error) {
	br := bufio.NewReader(r)
	head, err := br.Peek(len(ageHeader))
	if err != nil && !errors.Is(err, io.EOF) {
		return false, br, fmt.Errorf("read archive: %w", err)
	}
	return bytes.Equal(head, []byte(ageHeader)), br, nil
}

// Entry is a member read from an archive.
type Entry struct {
	Header *tar.Header
	Body   io.Reader
}

// ErrIdentity means the archive is encrypted and no identity was given.
var ErrIdentity = errors.New("backup: the archive is encrypted: give the private key (--identity)")

// ReadArchive decrypts (when encrypted) and reads an archive, calling fn
// for every member but the manifest, then checks every part against the
// manifest and returns it. fn must read Body to the end or not at all.
func ReadArchive(r io.Reader, identities []age.Identity, fn func(Entry) error) (Manifest, error) {
	enc, br, err := Encrypted(r)
	if err != nil {
		return Manifest{}, err
	}
	src := br
	if enc {
		if len(identities) == 0 {
			return Manifest{}, ErrIdentity
		}
		dr, err := age.Decrypt(br, identities...)
		if err != nil {
			return Manifest{}, fmt.Errorf("déchiffrement : %w", err)
		}
		src = dr
	}
	tr := tar.NewReader(src)
	seen := map[string]Part{}
	var m *Manifest
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return Manifest{}, fmt.Errorf("archive illisible : %w", err)
		}
		clean := path.Clean(hdr.Name)
		if strings.HasPrefix(clean, "../") || clean == ".." || path.IsAbs(clean) {
			return Manifest{}, fmt.Errorf("archive : chemin refusé %q", hdr.Name)
		}
		if hdr.Name == ManifestName {
			var mm Manifest
			if err := json.NewDecoder(io.LimitReader(tr, 64<<20)).Decode(&mm); err != nil {
				return Manifest{}, fmt.Errorf("manifeste illisible : %w", err)
			}
			m = &mm
			continue
		}
		if m != nil {
			return Manifest{}, errors.New("archive : des fichiers suivent le manifeste")
		}
		h := sha256.New()
		body := io.TeeReader(tr, h)
		if fn != nil {
			if err := fn(Entry{Header: hdr, Body: body}); err != nil {
				return Manifest{}, err
			}
		}
		n, err := io.Copy(io.Discard, body)
		if err != nil {
			return Manifest{}, fmt.Errorf("archive illisible (%s) : %w", hdr.Name, err)
		}
		_ = n
		if hdr.Typeflag == tar.TypeReg {
			seen[hdr.Name] = Part{Name: hdr.Name, Size: hdr.Size, SHA256: hex.EncodeToString(h.Sum(nil))}
		}
	}
	if m == nil {
		return Manifest{}, errors.New("archive incomplète : pas de manifeste")
	}
	if m.Format != FormatVersion || m.Product != "libreds" {
		return Manifest{}, fmt.Errorf("format d'archive inconnu (%s %d)", m.Product, m.Format)
	}
	check := func(p Part) error {
		got, ok := seen[p.Name]
		switch {
		case !ok:
			return fmt.Errorf("archive incomplète : %s manquant", p.Name)
		case got.SHA256 != p.SHA256 || got.Size != p.Size:
			return fmt.Errorf("archive altérée : %s ne correspond pas au manifeste", p.Name)
		}
		return nil
	}
	if err := check(m.Database); err != nil {
		return Manifest{}, err
	}
	if m.Directory != nil {
		if err := check(m.Directory.Part); err != nil {
			return Manifest{}, err
		}
	}
	for _, f := range m.Files {
		if f.Dir || f.Link != "" {
			continue
		}
		if err := check(Part{Name: filesPrefix + strings.TrimPrefix(f.Path, "/"), Size: f.Size, SHA256: f.SHA256}); err != nil {
			return Manifest{}, err
		}
	}
	return *m, nil
}
