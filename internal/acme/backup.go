package acme

import (
	"crypto/tls"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"time"

	"andey-proxy/internal/backup"
	"andey-proxy/internal/config"
)

// reservedAccountID 若用作证书 ID，私钥文件会与 ACME 账户私钥同名。
const reservedAccountID = "account"

// ExportBackup 读取全部证书、私钥与 ACME 账户私钥。尚未签发的证书没有文件，直接跳过；
// 其他读取错误会中止导出，避免用户拿到一份不完整却显示成功的备份。
func (m *Manager) ExportBackup() (backup.Certificates, error) {
	out := backup.Certificates{Pairs: make(map[string]backup.CertificatePair)}
	key, err := os.ReadFile(m.accountKeyPath())
	if err != nil && !os.IsNotExist(err) {
		return out, err
	}
	out.AccountKey = string(key)
	for _, c := range m.certSnapshot() {
		certPEM, keyPEM, err := m.readPair(&c)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return out, err
		}
		out.Pairs[c.ID] = backup.CertificatePair{Cert: string(certPEM), Key: string(keyPEM)}
	}
	return out, nil
}

// RestoreBackup 在配置已恢复后写回证书文件，返回需要提示用户的问题。
// 文件名只取自已恢复配置中的证书 ID，不使用备份数据里的其他名称。
func (m *Manager) RestoreBackup(files backup.Certificates) []string {
	var warnings []string
	warn := func(format string, args ...any) { warnings = append(warnings, fmt.Sprintf(format, args...)) }
	if files.AccountKey != "" {
		if err := m.restoreAccountKey([]byte(files.AccountKey)); err != nil {
			warn("ACME 账户私钥未恢复: %v", err)
		}
	}
	for _, c := range m.certSnapshot() {
		pair, ok := files.Pairs[c.ID]
		if !ok {
			// 自动证书会重新申请；上传的证书无法自动补回，必须告知用户。
			if certSource(c) == "uploaded" {
				if _, _, err := m.readPair(&c); err != nil {
					warn("证书「%s」的文件不在备份中，请重新上传", c.Name)
				}
			}
			continue
		}
		restored, err := m.restorePair(&c, []byte(pair.Cert), []byte(pair.Key))
		if err != nil {
			warn("证书「%s」未恢复: %v", c.Name, err)
			continue
		}
		if restored && len(c.Mappings) > 0 {
			m.autoSyncMappings(c.ID)
		}
	}
	return warnings
}

func (m *Manager) certSnapshot() []config.CertConf {
	m.cfg.RLock()
	defer m.cfg.RUnlock()
	return append([]config.CertConf(nil), m.cfg.Certs...)
}

func (m *Manager) readPair(c *config.CertConf) (certPEM, keyPEM []byte, err error) {
	m.pairMu.RLock()
	defer m.pairMu.RUnlock()
	certFile, keyFile := m.certPath(c)
	if certPEM, err = os.ReadFile(certFile); err != nil {
		return nil, nil, err
	}
	keyPEM, err = os.ReadFile(keyFile)
	return certPEM, keyPEM, err
}

// restorePair 写回一对证书。设备上已有覆盖相同域名且到期更晚的证书时保留现有文件，
// 避免用旧备份覆盖刚续签的证书；此时返回 false。
func (m *Manager) restorePair(c *config.CertConf, certPEM, keyPEM []byte) (bool, error) {
	if c.ID == "" || c.ID != filepath.Base(c.ID) || c.ID == "." || c.ID == ".." || c.ID == reservedAccountID {
		return false, errors.New("证书 ID 无效")
	}
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return false, errors.New("证书与私钥不匹配或无法解析")
	}
	leaf, err := certificateLeaf(&pair)
	if err != nil {
		return false, errors.New("证书内容无法解析")
	}
	certFile, keyFile := m.certPath(c)
	m.pairMu.Lock()
	defer m.pairMu.Unlock()
	notAfter := leaf.NotAfter
	replaced := true
	if current, err := tls.LoadX509KeyPair(certFile, keyFile); err == nil && coversDomains(&current, c.Domains) {
		if currentLeaf, err := certificateLeaf(&current); err == nil && currentLeaf.NotAfter.After(notAfter) {
			notAfter, replaced = currentLeaf.NotAfter, false
		}
	}
	if replaced {
		if err := os.MkdirAll(m.certsDir(), 0o700); err != nil {
			return false, err
		}
		if err := writeCertificatePair(certFile, keyFile, certPEM, keyPEM); err != nil {
			return false, err
		}
		m.invalidate(c.ID)
	}
	m.writeResult(c.ID, notAfter.Format(time.RFC3339), "")
	return replaced, nil
}

func (m *Manager) restoreAccountKey(data []byte) error {
	if _, err := parseAccountKey(data); err != nil {
		return errors.New("私钥内容无法解析")
	}
	m.accountMu.Lock()
	defer m.accountMu.Unlock()
	if err := os.MkdirAll(m.certsDir(), 0o700); err != nil {
		return err
	}
	tmp, err := writeTempFile(m.certsDir(), ".account-key-*", data)
	if err != nil {
		return err
	}
	if err := os.Rename(tmp, m.accountKeyPath()); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if dir, err := os.Open(m.certsDir()); err == nil {
		if err := dir.Sync(); err != nil {
			log.Printf("[acme] 同步证书目录失败: %v", err)
		}
		_ = dir.Close()
	}
	return nil
}
