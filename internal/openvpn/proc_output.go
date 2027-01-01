package openvpn

import (
	"regexp"
	"strings"
	"sync"
)

const defaultProcessOutputMaxBytes = 24 * 1024

var ovpnTimestampPrefixRe = regexp.MustCompile(`^(?:\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}|\w{3}\s+\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\s+\d{4})\s+`)

// processOutputBuffer is a thread-safe bounded buffer capturing stdout/stderr from xyhomeip-openvpn
// so pre-management-socket startup errors are never lost when the child process exits early.
type processOutputBuffer struct {
	mu  sync.Mutex
	max int
	buf []byte
}

func newProcessOutputBuffer(maxBytes int) *processOutputBuffer {
	if maxBytes <= 0 {
		maxBytes = defaultProcessOutputMaxBytes
	}
	return &processOutputBuffer{max: maxBytes}
}

func (b *processOutputBuffer) Write(p []byte) (int, error) {
	n := len(p)
	if b == nil || n == 0 {
		return n, nil
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if n >= b.max {
		b.buf = append(b.buf[:0], p[n-b.max:]...)
		return n, nil
	}
	if len(b.buf)+n > b.max {
		drop := len(b.buf) + n - b.max
		copy(b.buf, b.buf[drop:])
		b.buf = b.buf[:len(b.buf)-drop]
	}
	b.buf = append(b.buf, p...)
	return n, nil
}

func (b *processOutputBuffer) String() string {
	if b == nil {
		return ""
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return string(b.buf)
}

// SanitizeDynamicUIErrorText strips OpenVPN log timestamps and normalizes away parentheses and interpuncts
// so dynamic backend error strings rendered in UI banners strictly comply with project UI text rules.
func SanitizeDynamicUIErrorText(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	s = ovpnTimestampPrefixRe.ReplaceAllString(s, "")
	s = strings.ReplaceAll(s, "\u00b7", "/")
	s = strings.ReplaceAll(s, "（", "(")
	s = strings.ReplaceAll(s, "）", ")")

	// Iteratively flatten "(detail)" into ", detail" (or strip empty parens) without leaving any '(' or ')'.
	for i := 0; i < 8 && strings.ContainsAny(s, "()"); i++ {
		openIdx := strings.LastIndexByte(s, '(')
		if openIdx < 0 {
			s = strings.ReplaceAll(s, ")", "")
			break
		}
		closeRel := strings.IndexByte(s[openIdx+1:], ')')
		if closeRel < 0 {
			s = s[:openIdx] + " " + s[openIdx+1:]
			continue
		}
		closeIdx := openIdx + 1 + closeRel
		inner := strings.TrimSpace(s[openIdx+1 : closeIdx])
		prefix := strings.TrimRight(s[:openIdx], " \t")
		suffix := strings.TrimLeft(s[closeIdx+1:], " \t")
		if inner == "" {
			s = strings.TrimSpace(prefix + " " + suffix)
			continue
		}
		sep := ", "
		if prefix == "" || strings.HasSuffix(prefix, ":") || strings.HasSuffix(prefix, "：") || strings.HasSuffix(prefix, ",") || strings.HasSuffix(prefix, "，") {
			sep = " "
		}
		joined := prefix + sep + inner
		if suffix != "" {
			if strings.HasPrefix(suffix, ":") || strings.HasPrefix(suffix, ",") || strings.HasPrefix(suffix, ".") || strings.HasPrefix(suffix, "，") || strings.HasPrefix(suffix, "：") {
				joined += suffix
			} else {
				joined += " " + suffix
			}
		}
		s = strings.TrimSpace(joined)
	}
	s = strings.NewReplacer("(", " ", ")", " ", "（", " ", "）", " ").Replace(s)
	return strings.Join(strings.Fields(s), " ")
}

// ExtractFatalOpenVPNError inspects captured OpenVPN stdout/stderr lines and returns the most
// actionable failure state and sanitized human-readable message when the process exits abnormally.
func ExtractFatalOpenVPNError(rawOutput string) (state string, msg string) {
	trimmedAll := strings.TrimSpace(rawOutput)
	if trimmedAll == "" {
		return "", ""
	}
	lines := strings.Split(strings.ReplaceAll(trimmedAll, "\r\n", "\n"), "\n")

	var fallbackLine string
	for _, rawLine := range lines {
		clean := SanitizeDynamicUIErrorText(rawLine)
		if clean == "" {
			continue
		}
		lower := strings.ToLower(clean)
		if strings.HasPrefix(lower, "note:") ||
			strings.HasPrefix(lower, "deprecated option:") ||
			strings.HasPrefix(lower, "exiting due to fatal error") ||
			strings.HasPrefix(lower, "use --help for more information") {
			continue
		}

		if strings.Contains(clean, "AUTH_FAILED") {
			return StateAuthFailed, "服务端拒绝认证: AUTH_FAILED，请检查专网账号密码或客户端证书"
		}
		if strings.Contains(lower, "private key password verification failed") ||
			strings.Contains(lower, "cannot load private key") ||
			strings.Contains(lower, "bad decrypt") {
			return StateAuthFailed, "客户端私钥解密失败，请核对私钥口令"
		}
		if strings.Contains(lower, "all wintun adapters on this system are currently in use") {
			return StateError, "系统 Wintun 专网虚拟网卡正被占用，请稍后重试"
		}
		if strings.Contains(lower, "unsupported cipher in --data-ciphers") ||
			(strings.Contains(lower, "cipher ") && strings.Contains(lower, "not supported")) ||
			strings.Contains(lower, "--data-ciphers list contains") {
			return StateError, "专网加密算法不兼容: " + clean
		}
		if strings.Contains(lower, "ca md too weak") ||
			strings.Contains(lower, "ee key too small") ||
			strings.Contains(lower, "dh key too small") {
			return StateError, "专网证书签名或密钥强度过旧，被 OpenSSL 3 安全策略拒绝: " + clean
		}
		if strings.Contains(clean, "VERIFY ERROR:") ||
			strings.Contains(lower, "cannot load inline certificate") ||
			strings.Contains(lower, "cannot load certificate") {
			return StateError, "专网证书校验失败: " + clean
		}
		if strings.Contains(lower, "cannot resolve host address") {
			return StateError, "无法解析专网服务端地址: " + clean
		}
		if strings.Contains(clean, "Cannot open TUN/TAP dev") ||
			strings.Contains(clean, "Cannot allocate TUN/TAP dev") ||
			strings.Contains(clean, "Failed to open utun device") {
			return StateError, "无法创建专网虚拟网卡: " + clean
		}
		if strings.Contains(clean, "Options error:") ||
			strings.Contains(clean, "TLS Error:") ||
			strings.Contains(clean, "OpenSSL: error:") ||
			strings.Contains(lower, "failed to load provider") ||
			strings.Contains(clean, "ERROR:") ||
			strings.Contains(lower, "fatal error") {
			fallbackLine = clean
		}
	}
	if fallbackLine != "" {
		return StateError, fallbackLine
	}
	return "", ""
}
