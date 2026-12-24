package backup

import (
	"encoding/json"
	"errors"
)

// certificatesField 是备份明文中附带证书文件的字段。它与配置字段平级：
// 旧版本导入时会忽略该字段，新版本导入旧备份时该字段缺失，两个方向都兼容。
const certificatesField = "certificateFiles"

// CertificatePair 是一张证书的 PEM 内容。
type CertificatePair struct {
	Cert string `json:"cert"`
	Key  string `json:"key"`
}

// Certificates 是不在配置文件内、单独落盘的证书材料。
type Certificates struct {
	AccountKey string                     `json:"accountKey,omitempty"` // ACME 账户私钥 PEM
	Pairs      map[string]CertificatePair `json:"pairs,omitempty"`      // key: 证书 ID
}

// WithCertificates 把证书材料并入配置明文，随备份一同加密。
func WithCertificates(plain []byte, certs Certificates) ([]byte, error) {
	if certs.AccountKey == "" && len(certs.Pairs) == 0 {
		return plain, nil
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(plain, &fields); err != nil {
		return nil, err
	}
	data, err := json.Marshal(certs)
	if err != nil {
		return nil, err
	}
	fields[certificatesField] = data
	return json.Marshal(fields)
}

// CertificatesOf 取出备份明文中的证书材料；旧版备份没有该字段，返回空值。
func CertificatesOf(plain []byte) (Certificates, error) {
	var body struct {
		Certificates Certificates `json:"certificateFiles"`
	}
	if err := json.Unmarshal(plain, &body); err != nil {
		return Certificates{}, errors.New("备份中的证书数据格式无效")
	}
	return body.Certificates, nil
}
