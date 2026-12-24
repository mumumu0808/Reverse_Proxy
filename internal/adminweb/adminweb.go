// Package adminweb serves the embedded management frontend.
package adminweb

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"embed"
	"fmt"
	"io"
	"io/fs"
	"mime"
	"net/http"
	"path"
	"strconv"
	"strings"
	"time"
)

//go:embed dist
var distFS embed.FS

func Handler() http.Handler {
	sub, err := fs.Sub(distFS, "dist")
	if err != nil {
		panic(err)
	}
	return assetHandler(sub)
}

// asset 记录一个资源以哪些形式嵌入。多数资源只有 gzip 副本。
type asset struct {
	plain, gzip string // 各形式的 ETag，空表示没有嵌入该形式
}

// Assets are compressed at build time, so requests normally read directly from
// embed.FS. Only a client that does not accept gzip costs a decompression.
func assetHandler(files fs.FS) http.Handler {
	assets := map[string]asset{}
	err := fs.WalkDir(files, ".", func(name string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() {
			return nil
		}
		f, err := files.Open(name)
		if err != nil {
			return err
		}
		sum := sha256.New()
		_, err = io.Copy(sum, f)
		_ = f.Close()
		if err != nil {
			return err
		}
		original, compressed := strings.CutSuffix(name, ".gz")
		entryInfo := assets[original]
		if compressed {
			entryInfo.gzip = fmt.Sprintf(`"%x"`, sum.Sum(nil))
		} else {
			entryInfo.plain = fmt.Sprintf(`"%x"`, sum.Sum(nil))
		}
		assets[original] = entryInfo
		return nil
	})
	if err != nil {
		panic(err)
	}
	if _, ok := assets["index.html"]; !ok {
		panic("embedded index.html missing")
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name := strings.TrimPrefix(r.URL.Path, "/")
		if strings.HasSuffix(name, ".gz") {
			http.NotFound(w, r)
			return
		}
		if _, ok := assets[name]; !ok {
			name = "index.html"
		}
		etags := assets[name]
		if name == "index.html" {
			w.Header().Set("Cache-Control", "no-store")
		} else if strings.HasPrefix(name, "assets/") {
			w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
		} else {
			w.Header().Set("Cache-Control", "no-cache")
		}
		if etags.gzip != "" {
			w.Header().Add("Vary", "Accept-Encoding")
		}
		encoding, ok := negotiateEncoding(r.Header.Get("Accept-Encoding"), etags.gzip != "", r.Header.Get("Range") != "")
		if !ok {
			http.Error(w, "No acceptable content encoding", http.StatusNotAcceptable)
			return
		}
		var content io.ReadSeeker
		var etag string
		switch {
		case encoding == "gzip":
			f, err := files.Open(name + ".gz")
			if err != nil {
				http.NotFound(w, r)
				return
			}
			defer f.Close()
			seeker, ok := f.(io.ReadSeeker)
			if !ok {
				http.Error(w, "Resource unavailable", 500)
				return
			}
			content, etag = seeker, etags.gzip
			w.Header().Set("Content-Encoding", "gzip")
			if info, err := f.Stat(); err == nil {
				w.Header().Set("Content-Length", strconv.FormatInt(info.Size(), 10))
			}
		case etags.plain != "":
			data, err := fs.ReadFile(files, name)
			if err != nil {
				http.NotFound(w, r)
				return
			}
			content, etag = bytes.NewReader(data), etags.plain
		default:
			data, err := gunzip(files, name+".gz")
			if err != nil {
				http.Error(w, "Resource unavailable", 500)
				return
			}
			// 与 gzip 形式内容不同，ETag 也必须不同。
			content, etag = bytes.NewReader(data), strings.TrimSuffix(etags.gzip, `"`)+`-identity"`
		}
		if typ := mime.TypeByExtension(path.Ext(name)); typ != "" {
			w.Header().Set("Content-Type", typ)
		}
		w.Header().Set("ETag", etag)
		http.ServeContent(w, r, path.Base(name), time.Time{}, content)
	})
}

func gunzip(files fs.FS, name string) ([]byte, error) {
	f, err := files.Open(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	reader, err := gzip.NewReader(f)
	if err != nil {
		return nil, err
	}
	defer reader.Close()
	return io.ReadAll(reader)
}
