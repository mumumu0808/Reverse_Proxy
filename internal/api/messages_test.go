package api

import (
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
	"unicode"
)

var (
	formatVerb       = regexp.MustCompile(`%[-+#0-9.]*[a-zA-Z]`)
	validationPrefix = regexp.MustCompile(`^validation:\d+:`)
	// 只写入日志、或只用于匹配文本的调用；这些字符串不会成为界面错误。
	logOnlyCall = regexp.MustCompile(`^(log\.(Printf|Fatalf)|logcenter\.Add|s\.logf|c\.Add|fmt\.F[a-z]+|strings\.\w+|regexp\.MustCompile|s\.noteCapacityDrop)$`)
)

// TestServerMessagesHaveEnglishText 保证后端新增的中文提示都有英文对照，
// 否则英文界面会直接显示中文。模板中的变量统一写成 {}。
func TestServerMessagesHaveEnglishText(t *testing.T) {
	raw, err := os.ReadFile("../../web/src/locales/server-messages.en.json")
	if err != nil {
		t.Fatal(err)
	}
	english := map[string]string{}
	if err := json.Unmarshal(raw, &english); err != nil {
		t.Fatal(err)
	}
	used := map[string]string{}
	err = filepath.WalkDir("..", func(path string, _ fs.DirEntry, walkErr error) error {
		if walkErr != nil || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return walkErr
		}
		file, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
		if err != nil {
			return err
		}
		collectMessages(file, "", func(message string) { used[message] = path })
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	var problems []string
	for message, path := range used {
		if english[message] == "" {
			problems = append(problems, "缺少英文: "+strconv.Quote(message)+" ("+path+")")
		}
	}
	for message := range english {
		if used[message] == "" {
			problems = append(problems, "已无人使用: "+strconv.Quote(message))
		}
	}
	sort.Strings(problems)
	if len(problems) > 0 {
		t.Fatalf("请更新 web/src/locales/server-messages.en.json:\n%s", strings.Join(problems, "\n"))
	}
}

func collectMessages(node ast.Node, call string, add func(string)) {
	ast.Inspect(node, func(n ast.Node) bool {
		if n == node {
			return true
		}
		switch v := n.(type) {
		case *ast.CallExpr:
			collectMessages(&ast.ParenExpr{X: v.Fun}, call, add)
			for _, arg := range v.Args {
				collectMessages(&ast.ParenExpr{X: arg}, callName(v.Fun), add)
			}
			return false
		case *ast.BasicLit, *ast.BinaryExpr:
			if binary, ok := v.(*ast.BinaryExpr); ok && binary.Op != token.ADD {
				return true
			}
			var nested []ast.Expr
			text := formatVerb.ReplaceAllString(messageTemplate(v.(ast.Expr), &nested), "{}")
			text = validationPrefix.ReplaceAllString(text, "")
			if !logOnlyCall.MatchString(call) && strings.ContainsFunc(text, func(r rune) bool { return unicode.Is(unicode.Han, r) }) {
				add(text)
			}
			for _, expr := range nested {
				collectMessages(&ast.ParenExpr{X: expr}, call, add)
			}
			return false
		}
		return true
	})
}

// messageTemplate 把字符串拼接还原为一条模板，非字面量部分记为 {}。
func messageTemplate(expr ast.Expr, nested *[]ast.Expr) string {
	switch v := expr.(type) {
	case *ast.BasicLit:
		if v.Kind == token.STRING {
			text, _ := strconv.Unquote(v.Value)
			return text
		}
		return "{}"
	case *ast.BinaryExpr:
		if v.Op == token.ADD {
			return messageTemplate(v.X, nested) + messageTemplate(v.Y, nested)
		}
	}
	if binary, ok := expr.(*ast.BinaryExpr); ok {
		*nested = append(*nested, binary.X, binary.Y)
		return "{}"
	}
	*nested = append(*nested, expr)
	return "{}"
}

func callName(expr ast.Expr) string {
	switch v := expr.(type) {
	case *ast.Ident:
		return v.Name
	case *ast.SelectorExpr:
		return callName(v.X) + "." + v.Sel.Name
	}
	return "?"
}
