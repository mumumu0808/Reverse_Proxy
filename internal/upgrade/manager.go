package upgrade

import (
	"archive/tar"
	"bufio"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"debug/elf"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"mime/multipart"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"andey-proxy/internal/diskspace"
)

const maxRunSize = 100 << 20
const payloadMarker = "__PAYLOAD_BELOW__"
const binaryName = "andey-proxy"
const statusFileName = "update-status.json"

// spaceMargin 是写入更新文件后仍须保留的可用空间，避免占满闪存影响配置保存。
const spaceMargin = 1 << 20
const releasePublicKey = "umIQ8sxGGf3XRLWs24h36YB9XZ6pFtIcCvKuKLh91Pw="

var versionPattern = regexp.MustCompile(`^v?[0-9]+\.[0-9]+\.[0-9]+(?:[-+][0-9A-Za-z.-]+)?$`)

type State string

const (
	StateIdle       State = "idle"
	StateInspecting State = "inspecting"
	StateInspected  State = "inspected"
	StateInstalling State = "installing"
	StateRestarting State = "restarting"
	StateDone       State = "done"
	StateFailed     State = "failed"
)

type Status struct {
	State      State       `json:"state"`
	Version    string      `json:"version,omitempty"`
	Error      string      `json:"error,omitempty"`
	Note       string      `json:"note,omitempty"`
	Inspection *Inspection `json:"inspection,omitempty"`
	// Attempts 是新版本在确认正常之前已启动的次数，只用于启动保护。
	Attempts int `json:"attempts,omitempty"`
}
type Manifest struct {
	Version string `json:"version"`
	GOOS    string `json:"goos"`
	GOARCH  string `json:"goarch"`
	Size    int64  `json:"size"`
	SHA256  string `json:"sha256"`
	// FilesSHA256 是包内 files.sha256 的摘要，使签名同时覆盖启动脚本与 LuCI 文件。
	FilesSHA256 string `json:"filesSha256,omitempty"`
}
type Inspection struct {
	UploadID string `json:"uploadId"`
	Manifest
	Compatible bool `json:"compatible"`
	Downgrade  bool `json:"downgrade"`
	Signed     bool `json:"signed"`
}
type stagedPackage struct {
	binaryPath string
	support    map[string][]byte
	inspection Inspection
	expires    time.Time
}
type Manager struct {
	version, dir string
	statusPath   string
	restart      func() error
	verify       func(path, version string) error
	freeSpace    func(string) (uint64, error)
	publicKey    string // base64 编码的 Ed25519 公钥
	root         string // 仅供测试：系统文件的根目录
	mu           sync.Mutex
	state        State
	errMsg, note string
	attempts     int
	unconfirmed  bool // 本进程就是刚更新、尚待确认的新版本
	staged       *stagedPackage
}

func NewManager(version, dir string) *Manager {
	cleanupStaleUploads(dir)
	m := &Manager{version: version, dir: dir, statusPath: filepath.Join(dir, statusFileName), state: StateIdle, restart: startRestart, publicKey: releasePublicKey, verify: verifyExecutable, freeSpace: diskspace.Free}
	if data, err := os.ReadFile(m.statusPath); err == nil {
		var previous Status
		if json.Unmarshal(data, &previous) == nil {
			m.state, m.errMsg, m.note, m.attempts = previous.State, previous.Error, previous.Note, previous.Attempts
			if previous.Version != "" && previous.State == StateRestarting && compareVersions(version, previous.Version) != 0 {
				m.state = StateFailed
				m.errMsg = fmt.Sprintf("服务已重新启动，但运行版本 %s 与待安装版本 %s 不一致", version, previous.Version)
			}
			m.unconfirmed = m.state == StateRestarting
		} else {
			m.state = StateFailed
			m.errMsg = "更新状态文件损坏"
		}
	}
	return m
}
func (m *Manager) Version() string { return m.version }
func (m *Manager) Status() Status {
	m.mu.Lock()
	defer m.mu.Unlock()
	ver := m.version
	var inspection *Inspection
	if m.staged != nil {
		ver = m.staged.inspection.Version
		copy := m.staged.inspection
		inspection = &copy
	}
	return Status{State: m.state, Version: ver, Error: m.errMsg, Note: m.note, Inspection: inspection}
}

const restartingNote = "新版本已安装，服务即将重启"

// MarkStarted 在新进程稳定运行 BootConfirmDelay 后确认上一次更新成功。
func (m *Manager) MarkStarted() {
	m.mu.Lock()
	defer m.mu.Unlock()
	// 旧进程在安装后也处于 restarting，不能由它确认新版本。
	if m.state != StateRestarting || !m.unconfirmed {
		return
	}
	m.unconfirmed = false
	m.state = StateDone
	m.errMsg = ""
	m.attempts = 0
	if m.note == "" || m.note == restartingNote {
		m.note = "新版本已启动"
	}
	_ = m.persistStatusLocked(m.version)
	_ = os.RemoveAll(rollbackDir(m.dir))
	log.Printf("[update] 更新 %s 已完成并成功启动", m.version)
}

func (m *Manager) InspectUpload(w http.ResponseWriter, r *http.Request) (*Inspection, error) {
	m.mu.Lock()
	if m.staged != nil || m.state == StateInspecting || m.state == StateInstalling || m.state == StateRestarting {
		m.mu.Unlock()
		return nil, errors.New("已有更新包正在处理")
	}
	m.state = StateInspecting
	m.mu.Unlock()
	completed := false
	defer func() {
		if completed {
			return
		}
		m.mu.Lock()
		if m.state == StateInspecting {
			m.state = StateIdle
		}
		m.mu.Unlock()
	}()
	r.Body = http.MaxBytesReader(w, r.Body, maxRunSize+(1<<20))
	// 用 MultipartReader 流式读取，直接落到配置目录；ParseMultipartForm 会把
	// 大文件暂存到 os.TempDir()，OpenWrt 上 /tmp 是 tmpfs（占内存），有 OOM 风险。
	mr, err := r.MultipartReader()
	if err != nil {
		return nil, fmt.Errorf("更新包超过 100 MiB 或格式错误")
	}
	var part *multipart.Part
	for {
		p, e := mr.NextPart()
		if e == io.EOF {
			return nil, errors.New("请选择 .run 更新包")
		}
		if e != nil {
			return nil, fmt.Errorf("更新包超过 100 MiB 或格式错误")
		}
		if p.FormName() == "package" {
			part = p
			break
		}
		p.Close()
	}
	defer part.Close()
	if !strings.HasSuffix(strings.ToLower(part.FileName()), ".run") {
		return nil, errors.New("只支持 .run 更新包")
	}
	tmp, err := os.CreateTemp(m.dir, "update-*.run")
	if err != nil {
		return nil, err
	}
	_ = tmp.Chmod(0o600)
	n, copyErr := io.Copy(tmp, io.LimitReader(part, maxRunSize+1))
	closeErr := tmp.Close()
	if copyErr != nil || closeErr != nil || n > maxRunSize {
		_ = os.Remove(tmp.Name())
		return nil, errors.New("保存更新包失败或文件超过 100 MiB")
	}
	manifest, binPath, support, err := m.inspectSignedRun(tmp.Name())
	// 需要的内容已取出，立即删除原包，不与解出的主程序同时占用闪存。
	_ = os.Remove(tmp.Name())
	if err != nil {
		return nil, err
	}
	idBytes := make([]byte, 16)
	if _, err := rand.Read(idBytes); err != nil {
		_ = os.Remove(binPath)
		return nil, errors.New("生成上传标识失败")
	}
	id := hex.EncodeToString(idBytes)
	ins := Inspection{UploadID: id, Manifest: *manifest, Compatible: manifest.GOOS == runtime.GOOS && manifest.GOARCH == runtime.GOARCH, Signed: true, Downgrade: compareVersions(manifest.Version, m.version) < 0}
	if !ins.Compatible {
		_ = os.Remove(binPath)
		return nil, fmt.Errorf("更新包架构 %s/%s 与当前 %s/%s 不兼容", manifest.GOOS, manifest.GOARCH, runtime.GOOS, runtime.GOARCH)
	}
	m.mu.Lock()
	m.staged = &stagedPackage{binaryPath: binPath, support: support, inspection: ins, expires: time.Now().Add(10 * time.Minute)}
	m.state = StateInspected
	m.errMsg = ""
	m.note = ""
	m.mu.Unlock()
	completed = true
	time.AfterFunc(10*time.Minute, func() { m.expire(id) })
	log.Printf("[update] 更新包已通过签名与架构检查，版本: %s", ins.Version)
	return &ins, nil
}
func (m *Manager) Cancel(id string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.staged == nil || m.staged.inspection.UploadID != id {
		return false
	}
	m.removeStagedLocked()
	m.state = StateIdle
	log.Printf("[update] 已取消并删除临时更新包")
	return true
}
func (m *Manager) Install(id string, allowDowngrade bool) error {
	m.mu.Lock()
	if m.staged == nil || m.staged.inspection.UploadID != id {
		m.mu.Unlock()
		return errors.New("更新包不存在或已过期")
	}
	if time.Now().After(m.staged.expires) {
		m.removeStagedLocked()
		m.mu.Unlock()
		return errors.New("更新包已过期")
	}
	if m.staged.inspection.Downgrade && !allowDowngrade {
		m.mu.Unlock()
		return errors.New("默认禁止降级，请明确允许降级")
	}
	// 锁内取出 staged 并置 nil 转移所有权，过期定时器此后不会再误删安装中的文件。
	staged := m.staged
	m.staged = nil
	ver := staged.inspection.Version
	m.state = StateInstalling
	m.mu.Unlock()
	exe, err := executablePath()
	if err == nil {
		err = m.installBinary(staged.binaryPath, exe, ver)
	}
	_ = os.Remove(staged.binaryPath)
	if err != nil {
		m.fail(err)
		return err
	}
	rollback := func(failure error) error {
		if err := restoreBackupAt(exe); err != nil {
			failure = fmt.Errorf("%w；恢复备份也失败: %v", failure, err)
		}
		if err := restoreSaved(m.dir, false); err != nil {
			failure = fmt.Errorf("%w；%v", failure, err)
		}
		m.fail(failure)
		return failure
	}
	support := staged.support
	if exe != filepath.Join(m.root, installedBinary) {
		// 自定义安装位置没有配套的系统文件，只更新主程序。
		support = nil
	}
	kept, err := applySupportFiles(m.root, m.dir, support)
	if err != nil {
		return rollback(err)
	}
	m.mu.Lock()
	m.state = StateRestarting
	m.attempts = 0
	m.note = restartingNote
	if len(kept) > 0 {
		sort.Strings(kept)
		m.note = "以下文件有本机修改，已保留原样: " + strings.Join(kept, ", ")
		log.Printf("[update] %s", m.note)
	}
	if err := m.persistStatusLocked(ver); err != nil {
		m.mu.Unlock()
		return rollback(fmt.Errorf("保存更新状态失败: %w", err))
	}
	m.mu.Unlock()
	log.Printf("[update] 更新 %s 已安装，已安排服务重启", ver)
	go func() {
		time.Sleep(time.Second)
		if len(support) > 0 {
			reloadServiceManagers()
		}
		if err := m.restart(); err != nil {
			_ = rollback(fmt.Errorf("服务重启失败: %w", err))
			if len(support) > 0 {
				reloadServiceManagers()
			}
		}
	}()
	return nil
}
func (m *Manager) fail(err error) {
	m.mu.Lock()
	m.state = StateFailed
	m.errMsg = err.Error()
	m.note = ""
	m.attempts = 0
	_ = m.persistStatusLocked(m.version)
	m.mu.Unlock()
	log.Printf("[update] 更新失败: %v", err)
}

func (m *Manager) persistStatusLocked(version string) error {
	return writeStatus(m.statusPath, Status{State: m.state, Version: version, Error: m.errMsg, Note: m.note, Attempts: m.attempts})
}

func writeStatus(path string, status Status) error {
	data, err := json.Marshal(status)
	if err != nil {
		return err
	}
	return writeFileAtomic(path, data, 0o600)
}

func cleanupStaleUploads(dir string) {
	patterns := []string{filepath.Join(dir, "update-*.run"), filepath.Join(dir, "update-bin-*")}
	if exe, err := executablePath(); err == nil {
		// 替换主程序途中断电会留下同样大小的临时文件。
		patterns = append(patterns, filepath.Join(filepath.Dir(exe), ".andey-proxy-new-*"))
	}
	for _, pattern := range patterns {
		matches, _ := filepath.Glob(pattern)
		for _, path := range matches {
			if info, err := os.Lstat(path); err == nil && info.Mode().IsRegular() {
				_ = os.Remove(path)
			}
		}
	}
}
func (m *Manager) expire(id string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.staged != nil && m.staged.inspection.UploadID == id && time.Now().After(m.staged.expires) {
		m.removeStagedLocked()
		m.state = StateIdle
	}
}
func (m *Manager) removeStagedLocked() {
	if m.staged != nil {
		_ = os.Remove(m.staged.binaryPath)
		m.staged = nil
	}
}

func (m *Manager) inspectSignedRun(path string) (*Manifest, string, map[string][]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, "", nil, err
	}
	defer f.Close()
	br := bufio.NewReader(f)
	headerBytes := 0
	for {
		line, e := br.ReadSlice('\n')
		headerBytes += len(line)
		if e == bufio.ErrBufferFull || headerBytes > 64<<10 {
			return nil, "", nil, errors.New("更新包脚本头超过 64 KiB")
		}
		if trimLine(string(line)) == payloadMarker {
			break
		}
		if e != nil {
			return nil, "", nil, errors.New("更新包缺少 payload 标记")
		}
	}
	gz, err := gzip.NewReader(br)
	if err != nil {
		return nil, "", nil, errors.New("更新包 payload 无效")
	}
	defer gz.Close()
	tr := tar.NewReader(io.LimitReader(gz, maxRunSize+(2<<20)))
	var manifestBytes, sig []byte
	var binPath string
	var binSize int64
	var binDigest string
	support := make(map[string][]byte)
	var supportSize int64
	cleanup := func() {
		if binPath != "" {
			_ = os.Remove(binPath)
		}
	}
	for {
		h, e := tr.Next()
		if e == io.EOF {
			break
		}
		if e != nil {
			cleanup()
			return nil, "", nil, e
		}
		if h.Typeflag != tar.TypeReg {
			continue
		}
		name := strings.TrimPrefix(h.Name, "./")
		if _, ok := supportTargetFor(name); ok || name == payloadListName {
			if _, duplicate := support[name]; duplicate {
				cleanup()
				return nil, "", nil, errors.New("更新包包含重复文件: " + name)
			}
			if support[name], e = readSupportFile(tr, h.Size, &supportSize); e != nil {
				cleanup()
				return nil, "", nil, e
			}
			continue
		}
		switch filepath.Base(name) {
		case "manifest.json":
			if len(manifestBytes) != 0 {
				cleanup()
				return nil, "", nil, errors.New("更新包包含重复清单")
			}
			manifestBytes, e = io.ReadAll(io.LimitReader(tr, 1<<20))
		case "manifest.sig":
			if len(sig) != 0 {
				cleanup()
				return nil, "", nil, errors.New("更新包包含重复签名")
			}
			sig, e = io.ReadAll(io.LimitReader(tr, 4096))
		case binaryName:
			if binPath != "" {
				cleanup()
				return nil, "", nil, errors.New("更新包包含重复二进制")
			}
			if spaceErr := m.requireSpace(m.dir, h.Size, 0); spaceErr != nil {
				return nil, "", nil, spaceErr
			}
			tmp, createErr := os.CreateTemp(m.dir, "update-bin-*")
			if createErr != nil {
				return nil, "", nil, createErr
			}
			binPath = tmp.Name()
			_ = tmp.Chmod(0o700)
			hash := sha256.New()
			binSize, e = io.Copy(io.MultiWriter(tmp, hash), io.LimitReader(tr, maxRunSize+1))
			if e == nil && binSize > maxRunSize {
				e = errors.New("更新包内二进制超过 100 MiB")
			}
			if e == nil {
				e = tmp.Sync()
			}
			if closeErr := tmp.Close(); e == nil {
				e = closeErr
			}
			binDigest = hex.EncodeToString(hash.Sum(nil))
		}
		if e != nil {
			cleanup()
			return nil, "", nil, e
		}
	}
	if len(manifestBytes) == 0 || len(sig) == 0 || binPath == "" || binSize == 0 {
		cleanup()
		return nil, "", nil, errors.New("更新包缺少二进制、清单或签名")
	}
	pub, err := base64.StdEncoding.DecodeString(m.publicKey)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		cleanup()
		return nil, "", nil, errors.New("内置更新公钥无效")
	}
	sigRaw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(sig)))
	if err != nil || !ed25519.Verify(ed25519.PublicKey(pub), manifestBytes, sigRaw) {
		cleanup()
		return nil, "", nil, errors.New("更新包签名验证失败")
	}
	var manifest Manifest
	if json.Unmarshal(manifestBytes, &manifest) != nil || !versionPattern.MatchString(manifest.Version) || manifest.GOOS != "linux" {
		cleanup()
		return nil, "", nil, errors.New("更新清单的版本或平台无效")
	}
	if binSize != manifest.Size || binDigest != strings.ToLower(manifest.SHA256) {
		cleanup()
		return nil, "", nil, errors.New("更新包大小或 SHA256 校验失败")
	}
	support, err = verifySupportFiles(&manifest, support)
	if err != nil {
		cleanup()
		return nil, "", nil, err
	}
	ef, err := elf.Open(binPath)
	if err != nil {
		cleanup()
		return nil, "", nil, errors.New("更新包不是有效 ELF")
	}
	machine, elfType, byteOrder := ef.Machine, ef.Type, ef.Data
	_ = ef.Close()
	if (elfType != elf.ET_EXEC && elfType != elf.ET_DYN) || !elfMatches(machine, byteOrder, manifest.GOARCH) {
		cleanup()
		return nil, "", nil, errors.New("ELF 类型或架构与清单不一致")
	}
	return &manifest, binPath, support, nil
}
func elfMatches(m elf.Machine, data elf.Data, arch string) bool {
	switch arch {
	case "amd64":
		return m == elf.EM_X86_64 && data == elf.ELFDATA2LSB
	case "arm64":
		return m == elf.EM_AARCH64 && data == elf.ELFDATA2LSB
	case "arm":
		return m == elf.EM_ARM && data == elf.ELFDATA2LSB
	case "mips":
		return m == elf.EM_MIPS && data == elf.ELFDATA2MSB
	case "mipsle":
		return m == elf.EM_MIPS && data == elf.ELFDATA2LSB
	}
	return false
}

// requireSpace 确认写入 size 字节后仍有余量；reclaimable 是写入前会释放的字节数。
// 无法查询可用空间时不阻止更新，后续写入失败仍会安全中止。
func (m *Manager) requireSpace(dir string, size, reclaimable int64) error {
	free, err := m.freeSpace(dir)
	if err != nil {
		return nil
	}
	if needed := size - reclaimable + spaceMargin; needed > 0 && free < uint64(needed) {
		return fmt.Errorf("%s 可用空间不足：需要 %.1f MiB，当前可用 %.1f MiB，请释放空间后重试", dir, float64(needed)/(1<<20), float64(free)/(1<<20))
	}
	return nil
}

// installBinary 替换主程序，旧程序保留为 .bak。新程序在替换之前先试运行，
// 无法在本机执行的版本不会影响正在使用的程序。
func (m *Manager) installBinary(newBin, exe, version string) error {
	info, err := os.Stat(newBin)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(exe), ".andey-proxy-new-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	_ = tmp.Close()
	defer os.Remove(tmpName)
	// 同一文件系统内直接移动，不需要额外空间；跨文件系统时才复制。
	if err := os.Rename(newBin, tmpName); err != nil {
		var reclaimable int64
		if old, err := os.Lstat(exe + ".bak"); err == nil {
			reclaimable = old.Size()
		}
		if err := m.requireSpace(filepath.Dir(exe), info.Size(), reclaimable); err != nil {
			return err
		}
		_ = os.Remove(exe + ".bak")
		if err := copyFile(newBin, tmpName); err != nil {
			return err
		}
	}
	if err := os.Chmod(tmpName, 0o755); err != nil {
		return err
	}
	if err := m.verify(tmpName, version); err != nil {
		return err
	}
	return replaceExecutable(tmpName, exe)
}

func copyFile(from, to string) error {
	src, err := os.Open(from)
	if err != nil {
		return err
	}
	defer src.Close()
	dst, err := os.OpenFile(to, os.O_WRONLY|os.O_TRUNC, 0o755)
	if err != nil {
		return err
	}
	if _, err = io.Copy(dst, src); err == nil {
		err = dst.Sync()
	}
	if closeErr := dst.Close(); err == nil {
		err = closeErr
	}
	return err
}

// verifyExecutable 试运行已通过签名校验的新程序，确认它能在本机启动且版本一致。
func verifyExecutable(path, version string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	output, err := exec.CommandContext(ctx, path, "-v").Output()
	for retry := 0; retry < 5 && errors.Is(err, syscall.ETXTBSY); retry++ {
		// 其他协程同时创建子进程时，写入句柄可能被短暂继承。
		time.Sleep(200 * time.Millisecond)
		output, err = exec.CommandContext(ctx, path, "-v").Output()
	}
	if err != nil {
		return fmt.Errorf("新版本无法在本机运行，未替换当前程序: %w", err)
	}
	if got := strings.TrimSpace(string(output)); got != version {
		return fmt.Errorf("新程序版本 %q 与更新包版本 %q 不一致", got, version)
	}
	return nil
}

func replaceExecutable(tmpName, exe string) error {
	dir := filepath.Dir(exe)
	backup := exe + ".bak"
	_ = os.Remove(backup)
	if err := os.Rename(exe, backup); err != nil {
		return err
	}
	if err := os.Rename(tmpName, exe); err != nil {
		if rollbackErr := os.Rename(backup, exe); rollbackErr != nil {
			return fmt.Errorf("安装失败: %v；回滚失败: %w", err, rollbackErr)
		}
		return err
	}
	var err error
	if dirHandle, openErr := os.Open(dir); openErr == nil {
		err = dirHandle.Sync()
		_ = dirHandle.Close()
	} else {
		err = openErr
	}
	if err != nil {
		if rollbackErr := restoreBackupAt(exe); rollbackErr != nil {
			return fmt.Errorf("保存安装失败: %v；回滚失败: %w", err, rollbackErr)
		}
		return err
	}
	return nil
}

func executablePath() (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	if resolved, resolveErr := filepath.EvalSymlinks(exe); resolveErr == nil {
		exe = resolved
	}
	return exe, nil
}

func startRestart() error {
	var cmd *exec.Cmd
	if _, err := os.Stat("/etc/init.d/andey-proxy"); err == nil {
		cmd = exec.Command("/etc/init.d/andey-proxy", "restart")
	} else if systemctl, err := exec.LookPath("systemctl"); err == nil {
		// 本进程与 systemctl 同属一个 cgroup，停止服务时会一起收到终止信号；
		// 不等待重启完成，避免把被终止的 systemctl 误判为重启失败而回退。
		cmd = exec.Command(systemctl, "--no-block", "restart", "andey-proxy")
	} else {
		return errors.New("未找到可用的服务重启方式")
	}
	output, err := cmd.CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(output))
		if msg == "" {
			return err
		}
		return fmt.Errorf("%w: %s", err, msg)
	}
	return nil
}

func restoreBackupAt(exe string) error {
	backup := exe + ".bak"
	failed := exe + ".failed-update"
	if err := os.Rename(exe, failed); err != nil {
		return err
	}
	if err := os.Rename(backup, exe); err != nil {
		if restoreErr := os.Rename(failed, exe); restoreErr != nil {
			return fmt.Errorf("恢复备份失败: %v；保留当前程序失败: %w", err, restoreErr)
		}
		return err
	}
	_ = os.Remove(failed)
	dir, err := os.Open(filepath.Dir(exe))
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}

func trimLine(s string) string {
	return strings.TrimRight(s, "\r\n")
}
