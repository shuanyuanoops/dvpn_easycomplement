package supervisor

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

const (
	MarkerFileName = ".dvpn-lab-run-marker"
	MarkerMagic    = "dvpn-sim:lab-run:v1"

	// MaxUnixSocketPathBytes is the maximum usable byte length of a Linux
	// sockaddr_un.sun_path (108-byte kernel buffer minus 1 byte for NUL).
	MaxUnixSocketPathBytes = 107
)

// KnownIPCSocketNames enumerates every Unix domain socket created under <run-dir>/ipc/.
var KnownIPCSocketNames = []string{"tele.sock", "dp.sock", "esc.sock"}

// ValidateUnixSocketPath verifies that sockPath fits within Linux sockaddr_un
// byte limits (including NUL terminator). Uses byte length len(sockPath), NOT
// Unicode rune count, so multi-byte UTF-8 directory names are handled accurately.
func ValidateUnixSocketPath(sockPath string) error {
	if len(sockPath) > MaxUnixSocketPathBytes {
		return fmt.Errorf(
			"supervisor: Unix socket path %q is %d bytes (max %d bytes for Linux sockaddr_un including NUL); shorten --run-root or DVPN_LAB_ROOT",
			sockPath, len(sockPath), MaxUnixSocketPathBytes,
		)
	}
	return nil
}

// ValidateUDSPathBudget verifies that every Unix domain socket planned under
// <runDirPath>/ipc/ fits inside Linux sockaddr_un byte limits before creating
// any directory or launching any subprocess.
func ValidateUDSPathBudget(runDirPath string) error {
	ipcDir := filepath.Join(runDirPath, "ipc")
	for _, name := range KnownIPCSocketNames {
		if err := ValidateUnixSocketPath(filepath.Join(ipcDir, name)); err != nil {
			return err
		}
	}
	return nil
}

var validRunIDRe = regexp.MustCompile(`^[a-zA-Z0-9._-]+$`)

// DefaultRunRoot resolves the isolated run directory parent outside the repository.
func DefaultRunRoot() string {
	if v := strings.TrimSpace(os.Getenv("DVPN_LAB_ROOT")); v != "" {
		return v
	}
	if v := strings.TrimSpace(os.Getenv("XDG_RUNTIME_DIR")); v != "" {
		return v
	}
	return os.TempDir()
}

// RunManifest is persisted to <run-dir>/manifest.json (mode 0600, zero secrets).
type RunManifest struct {
	Schema      string         `json:"schema"`
	RunID       string         `json:"run_id"`
	Profile     string         `json:"profile"`
	PaddingMode string         `json:"padding_mode"`
	RunDir      string         `json:"run_dir"`
	CreatedAt   time.Time      `json:"created_at"`
	UpdatedAt   time.Time      `json:"updated_at"`
	UIAddr      string         `json:"ui_addr,omitempty"`
	Ports       map[string]int `json:"ports,omitempty"`
	PIDs        map[string]int `json:"pids,omitempty"`
	Status      string         `json:"status"`
}

// RunSummary is the sanitized entry returned by GET /api/lab/runs.
type RunSummary struct {
	RunID       string    `json:"run_id"`
	Profile     string    `json:"profile"`
	PaddingMode string    `json:"padding_mode,omitempty"`
	Status      string    `json:"status"`
	CreatedAt   time.Time `json:"created_at"`
	HasReport   bool      `json:"has_report"`
	Passed      *bool     `json:"passed,omitempty"`
	RunDir      string    `json:"run_dir"`
}

// RunDir represents one isolated, marker-protected test run directory.
type RunDir struct {
	RunID        string
	RootDir      string
	Path         string
	BinDir       string
	KeysDir      string
	IPCDir       string
	ClientDir    string
	RelaysDir    string
	EscrowDir    string
	LogsDir      string
	ArtifactsDir string
	WorkDir      string
	ManifestPath string
	ReportPath   string
	MarkerPath   string
}

// RelayDir returns the isolated 0700 directory for a single relay ID.
func (d *RunDir) RelayDir(relayID string) string {
	return filepath.Join(d.RelaysDir, strings.TrimSpace(relayID))
}

// CreateRunDir atomically creates a fresh 0700 run directory under root with an
// explicit marker file and standard subdirectories matching GPT.md §8.1.
func CreateRunDir(root, profile, paddingMode string) (*RunDir, error) {
	if strings.TrimSpace(root) == "" {
		root = DefaultRunRoot()
	}
	rootAbs, err := filepath.Abs(root)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(rootAbs, 0o700); err != nil {
		return nil, fmt.Errorf("supervisor: mkdir run root %s: %w", rootAbs, err)
	}
	rootReal, err := filepath.EvalSymlinks(rootAbs)
	if err != nil {
		rootReal = rootAbs
	}

	prefix := strings.TrimSpace(profile)
	if prefix == "" {
		prefix = "lab"
	}
	prefix = strings.ReplaceAll(prefix, "/", "-")
	ts := time.Now().UTC().Format("20060102T150405Z")

	// Atomically create a unique 0700 directory via mkdir(2) (fails with EEXIST
	// if already present; never replaces or moves inside a pre-existing directory,
	// and validates Linux UDS byte-length budget BEFORE creating any directory).
	var dirPath string
	var runID string
	for attempt := 0; attempt < 32; attempt++ {
		var rnd [4]byte
		if _, err := rand.Read(rnd[:]); err != nil {
			return nil, err
		}
		candID := fmt.Sprintf("%s-%s-%s", prefix, ts, hex.EncodeToString(rnd[:]))
		candPath := filepath.Join(rootReal, "dvpn-lab-"+candID)
		if err := ValidateUDSPathBudget(candPath); err != nil {
			return nil, err
		}
		err := os.Mkdir(candPath, 0o700)
		if err == nil {
			dirPath = candPath
			runID = candID
			break
		}
		if errors.Is(err, os.ErrExist) {
			continue
		}
		return nil, fmt.Errorf("supervisor: mkdir run dir %s: %w", candPath, err)
	}
	if dirPath == "" {
		return nil, errors.New("supervisor: failed to allocate unique run directory after 32 attempts")
	}
	if err := os.Chmod(dirPath, 0o700); err != nil {
		return nil, err
	}

	rd := &RunDir{
		RunID:        runID,
		RootDir:      rootReal,
		Path:         dirPath,
		BinDir:       filepath.Join(dirPath, "bin"),
		KeysDir:      filepath.Join(dirPath, "keys"),
		IPCDir:       filepath.Join(dirPath, "ipc"),
		ClientDir:    filepath.Join(dirPath, "client"),
		RelaysDir:    filepath.Join(dirPath, "relays"),
		EscrowDir:    filepath.Join(dirPath, "escrow"),
		LogsDir:      filepath.Join(dirPath, "logs"),
		ArtifactsDir: filepath.Join(dirPath, "artifacts"),
		WorkDir:      filepath.Join(dirPath, "work"),
		ManifestPath: filepath.Join(dirPath, "manifest.json"),
		ReportPath:   filepath.Join(dirPath, "report.json"),
		MarkerPath:   filepath.Join(dirPath, MarkerFileName),
	}

	for _, sub := range []string{
		rd.BinDir, rd.KeysDir, rd.IPCDir, rd.ClientDir,
		rd.RelaysDir,
		rd.RelayDir("relay-1"), rd.RelayDir("relay-2"), rd.RelayDir("relay-3"),
		rd.RelayDir("relay-4"), rd.RelayDir("relay-5"),
		rd.EscrowDir, rd.LogsDir, rd.ArtifactsDir, rd.WorkDir,
	} {
		if err := os.MkdirAll(sub, 0o700); err != nil {
			return nil, fmt.Errorf("supervisor: mkdir %s: %w", sub, err)
		}
		_ = os.Chmod(sub, 0o700)
	}

	markerContent := fmt.Sprintf("magic=%s\nrun_id=%s\nprofile=%s\ncreated_at=%s\n",
		MarkerMagic, runID, profile, time.Now().UTC().Format(time.RFC3339))
	if err := os.WriteFile(rd.MarkerPath, []byte(markerContent), 0o600); err != nil {
		return nil, fmt.Errorf("supervisor: write marker: %w", err)
	}

	now := time.Now().UTC()
	if err := rd.SaveManifest(&RunManifest{
		Schema:      "dvpn-lab-manifest/v1",
		RunID:       runID,
		Profile:     profile,
		PaddingMode: paddingMode,
		RunDir:      dirPath,
		CreatedAt:   now,
		UpdatedAt:   now,
		Ports:       make(map[string]int),
		PIDs:        make(map[string]int),
		Status:      "CREATED",
	}); err != nil {
		return nil, err
	}
	return rd, nil
}

// SaveManifest atomically persists the run manifest with 0600 permissions.
func (d *RunDir) SaveManifest(m *RunManifest) error {
	if d == nil || m == nil {
		return errors.New("supervisor: nil run dir or manifest")
	}
	m.UpdatedAt = time.Now().UTC()
	raw, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	tmp := d.ManifestPath + ".tmp"
	if err := os.WriteFile(tmp, append(raw, '\n'), 0o600); err != nil {
		return err
	}
	_ = os.Chmod(tmp, 0o600)
	return os.Rename(tmp, d.ManifestPath)
}

// VerifyRunMarker verifies that targetDir is a real direct child of root with a
// valid .dvpn-lab-run-marker matching runID.
func VerifyRunMarker(root, runID string) (string, error) {
	runID = strings.TrimSpace(runID)
	if !validRunIDRe.MatchString(runID) || strings.Contains(runID, "..") {
		return "", fmt.Errorf("supervisor: invalid run_id %q", runID)
	}
	if strings.TrimSpace(root) == "" {
		root = DefaultRunRoot()
	}
	rootAbs, err := filepath.Abs(root)
	if err != nil {
		return "", err
	}
	rootReal, err := filepath.EvalSymlinks(rootAbs)
	if err != nil {
		return "", err
	}
	target := filepath.Join(rootReal, "dvpn-lab-"+runID)
	fi, err := os.Lstat(target)
	if err != nil {
		return "", fmt.Errorf("supervisor: run dir not found: %w", err)
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
		return "", fmt.Errorf("supervisor: refusing non-directory or symlink target %s", target)
	}
	targetReal, err := filepath.EvalSymlinks(target)
	if err != nil {
		return "", err
	}
	if filepath.Dir(targetReal) != rootReal {
		return "", fmt.Errorf("supervisor: refusing path outside run root %s: %s", rootReal, targetReal)
	}
	raw, err := os.ReadFile(filepath.Join(targetReal, MarkerFileName))
	if err != nil {
		return "", fmt.Errorf("supervisor: missing %s in %s: %w", MarkerFileName, targetReal, err)
	}
	var gotMagic, gotID string
	for _, line := range strings.Split(string(raw), "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok {
			continue
		}
		if k == "magic" {
			gotMagic = v
		} else if k == "run_id" {
			gotID = v
		}
	}
	if gotMagic != MarkerMagic || gotID != runID {
		return "", fmt.Errorf("supervisor: marker verification failed in %s (magic=%q run_id=%q)", targetReal, gotMagic, gotID)
	}
	return targetReal, nil
}

// CleanRunDir deletes a single verified run directory under root. It refuses any
// path without a valid matching marker or outside root.
func CleanRunDir(root, runID string) (string, error) {
	verified, err := VerifyRunMarker(root, runID)
	if err != nil {
		return "", err
	}
	if err := os.RemoveAll(verified); err != nil {
		return "", err
	}
	return verified, nil
}

// ListRuns returns marker-verified run summaries under root, newest first.
func ListRuns(root string) ([]RunSummary, error) {
	if strings.TrimSpace(root) == "" {
		root = DefaultRunRoot()
	}
	entries, err := os.ReadDir(root)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	var out []RunSummary
	for _, ent := range entries {
		if !ent.IsDir() || !strings.HasPrefix(ent.Name(), "dvpn-lab-") {
			continue
		}
		runID := strings.TrimPrefix(ent.Name(), "dvpn-lab-")
		dirPath, err := VerifyRunMarker(root, runID)
		if err != nil {
			continue
		}
		sum := RunSummary{
			RunID:  runID,
			Status: "PRESERVED",
			RunDir: dirPath,
		}
		if raw, rerr := os.ReadFile(filepath.Join(dirPath, "manifest.json")); rerr == nil {
			var m RunManifest
			if json.Unmarshal(raw, &m) == nil {
				sum.Profile = m.Profile
				sum.PaddingMode = m.PaddingMode
				sum.CreatedAt = m.CreatedAt
				if m.Status != "" {
					sum.Status = m.Status
				}
			}
		}
		if raw, rerr := os.ReadFile(filepath.Join(dirPath, "report.json")); rerr == nil {
			sum.HasReport = true
			var rep struct {
				Passed *bool `json:"passed"`
			}
			if json.Unmarshal(raw, &rep) == nil && rep.Passed != nil {
				sum.Passed = rep.Passed
			}
		}
		out = append(out, sum)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].CreatedAt.After(out[j].CreatedAt)
	})
	return out, nil
}
