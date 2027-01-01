package openvpn

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"xy-home-ip/internal/model"
)

// ParseAndValidateSSHPrivateKey validates an SSH private key PEM (OpenSSH, Ed25519, RSA, ECDSA),
// returning needsKeyPass=true when the key is encrypted and passphrase is empty.
func ParseAndValidateSSHPrivateKey(rawPEM, passphrase string) (signer ssh.Signer, needsKeyPass bool, err error) {
	trimmed := strings.TrimSpace(strings.TrimPrefix(rawPEM, "\ufeff"))
	if trimmed == "" {
		return nil, false, errors.New("SSH 私钥内容不能为空")
	}
	if len(trimmed) > 256*1024 {
		return nil, false, errors.New("SSH 私钥体积超出限制")
	}
	s, pErr := ssh.ParsePrivateKey([]byte(trimmed))
	if pErr == nil {
		return s, false, nil
	}
	var passMissing *ssh.PassphraseMissingError
	if errors.As(pErr, &passMissing) || inspectKeyBlockEncrypted(trimmed) {
		if passphrase == "" {
			return nil, true, errors.New("该 SSH 私钥已加密，请输入私钥解密口令")
		}
		s2, err2 := ssh.ParsePrivateKeyWithPassphrase([]byte(trimmed), []byte(passphrase))
		if err2 != nil {
			return nil, true, errors.New("SSH 私钥口令验证失败，请核对私钥解密口令")
		}
		return s2, true, nil
	}
	return nil, false, fmt.Errorf("无法解析 SSH 私钥格式: %w", pErr)
}

func isSSHAuthFailureError(err error) bool {
	if err == nil {
		return false
	}
	lower := strings.ToLower(err.Error())
	return strings.Contains(lower, "unable to authenticate") ||
		strings.Contains(lower, "no supported methods remain") ||
		strings.Contains(lower, "permission denied")
}

type sshSessionCallbacks struct {
	onConnecting func()
	onConnected  func(remoteIPv4, hostFingerprint string)
	onReconnect  func(lastErr string)
	onAuthFailed func(errMsg string)
	onFatalError func(errMsg string)
	onTelemetry  func(upBytes, downBytes int64)
}

// sshSession manages a persistent SSH Bastion connection with keepalive monitoring,
// exponential reconnect, and a local loopback SOCKS5 proxy supporting remote VPC hostname resolution.
type sshSession struct {
	serverAddr string
	sshCfg     *ssh.ClientConfig
	socksSrv   *localSOCKS5Server
	cb         sshSessionCallbacks

	mu          sync.RWMutex
	client      *ssh.Client
	fingerprint string

	reconnectCh chan struct{}
	stopCh      chan struct{}
	closeOnce   sync.Once
	wg          sync.WaitGroup
}

func startSSHSession(
	prof model.OpenVPNProfile,
	rawPrivateKey string,
	cb sshSessionCallbacks,
) (*sshSession, error) {
	host := strings.Trim(strings.TrimSpace(prof.Server), "[]")
	if host == "" {
		return nil, errors.New("SSH 跳板机地址不能为空")
	}
	port := prof.Port
	if port <= 0 || port > 65535 {
		port = 22
	}
	user := strings.TrimSpace(prof.Username)
	if user == "" {
		return nil, errors.New("SSH 登录用户名不能为空")
	}

	var authMethods []ssh.AuthMethod
	authType := model.EffectiveSSHAuthType(prof.SSHAuthType)
	if authType == model.SSHAuthTypePassword {
		if prof.Password == "" {
			return nil, errSSHAuthCredMissing("请输入 SSH 登录密码")
		}
		pw := prof.Password
		authMethods = append(authMethods,
			ssh.Password(pw),
			ssh.KeyboardInteractive(func(_, _ string, questions []string, _ []bool) ([]string, error) {
				answers := make([]string, len(questions))
				for i := range questions {
					answers[i] = pw
				}
				return answers, nil
			}),
		)
	} else {
		signer, _, err := ParseAndValidateSSHPrivateKey(rawPrivateKey, prof.KeyPassphrase)
		if err != nil {
			return nil, errSSHAuthCredMissing(err.Error())
		}
		authMethods = append(authMethods, ssh.PublicKeys(signer))
	}

	sess := &sshSession{
		serverAddr:  net.JoinHostPort(host, strconv.Itoa(port)),
		cb:          cb,
		reconnectCh: make(chan struct{}, 1),
		stopCh:      make(chan struct{}),
	}

	sess.sshCfg = &ssh.ClientConfig{
		User:            user,
		Auth:            authMethods,
		Timeout:         10 * time.Second,
		HostKeyCallback: sess.captureHostKey,
	}

	socksSrv, err := startLocalSOCKS5Server(sess.dialThroughSSH)
	if err != nil {
		return nil, err
	}
	sess.socksSrv = socksSrv

	sess.wg.Add(2)
	go sess.supervisorLoop()
	go sess.telemetryLoop()
	return sess, nil
}

type sshCredError struct {
	msg string
}

func (e sshCredError) Error() string { return e.msg }

func errSSHAuthCredMissing(msg string) error {
	return sshCredError{msg: msg}
}

func isSSHCredError(err error) bool {
	var ce sshCredError
	return errors.As(err, &ce)
}

func (s *sshSession) captureHostKey(_ string, _ net.Addr, key ssh.PublicKey) error {
	if key != nil {
		fp := ssh.FingerprintSHA256(key)
		s.mu.Lock()
		s.fingerprint = fp
		s.mu.Unlock()
	}
	return nil
}

func (s *sshSession) SOCKSPort() int {
	if s == nil || s.socksSrv == nil {
		return 0
	}
	return s.socksSrv.Port()
}

func (s *sshSession) TriggerReconnect() {
	if s == nil {
		return
	}
	select {
	case s.reconnectCh <- struct{}{}:
	default:
	}
}

func (s *sshSession) Close() {
	if s == nil {
		return
	}
	s.closeOnce.Do(func() {
		close(s.stopCh)
		if s.socksSrv != nil {
			s.socksSrv.Close()
		}
		s.mu.Lock()
		cl := s.client
		s.client = nil
		s.mu.Unlock()
		if cl != nil {
			_ = cl.Close()
		}
		s.wg.Wait()
	})
}

func (s *sshSession) dialThroughSSH(ctx context.Context, network, address string) (net.Conn, error) {
	// Wait briefly if SSH session is mid-handshake or mid-reconnect
	deadline := time.Now().Add(3500 * time.Millisecond)
	var cl *ssh.Client
	for {
		s.mu.RLock()
		cl = s.client
		s.mu.RUnlock()
		if cl != nil {
			break
		}
		if time.Now().After(deadline) {
			return nil, errors.New("SSH 跳板隧道尚未就绪")
		}
		select {
		case <-s.stopCh:
			return nil, errors.New("SSH 跳板隧道已关闭")
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(80 * time.Millisecond):
		}
	}
	return cl.DialContext(ctx, network, address)
}

func (s *sshSession) telemetryLoop() {
	defer s.wg.Done()
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-s.stopCh:
			return
		case <-ticker.C:
			if s.cb.onTelemetry != nil && s.socksSrv != nil {
				up, down := s.socksSrv.Bytes()
				s.cb.onTelemetry(up, down)
			}
		}
	}
}

func (s *sshSession) supervisorLoop() {
	defer s.wg.Done()
	backoff := time.Second
	everConnected := false

	for {
		select {
		case <-s.stopCh:
			return
		default:
		}

		if !everConnected && s.cb.onConnecting != nil {
			s.cb.onConnecting()
		}

		cl, remoteIPv4, fp, err := s.connectOnce()
		if err != nil {
			select {
			case <-s.stopCh:
				return
			default:
			}

			// Never retry authentication failures in a loop to avoid locking out corporate SSH accounts (fail2ban / PAM)
			if isSSHAuthFailureError(err) {
				if s.cb.onAuthFailed != nil {
					s.cb.onAuthFailed("SSH 跳板认证失败，请核对用户名、密钥或密码: " + err.Error())
				}
				return
			}

			if !everConnected {
				if s.cb.onFatalError != nil {
					s.cb.onFatalError("连接 SSH 跳板机失败: " + err.Error())
				}
				return
			}

			if s.cb.onReconnect != nil {
				s.cb.onReconnect("SSH 隧道重连中: " + err.Error())
			}
			select {
			case <-s.stopCh:
				return
			case <-s.reconnectCh:
				backoff = time.Second
			case <-time.After(backoff):
				if backoff < 8*time.Second {
					backoff *= 2
				}
			}
			continue
		}

		everConnected = true
		backoff = time.Second
		s.mu.Lock()
		s.client = cl
		s.mu.Unlock()

		if s.cb.onConnected != nil {
			s.cb.onConnected(remoteIPv4, fp)
		}

		lostErr := s.monitorClient(cl)

		s.mu.Lock()
		if s.client == cl {
			s.client = nil
		}
		s.mu.Unlock()
		_ = cl.Close()

		select {
		case <-s.stopCh:
			return
		default:
		}

		errMsg := "连接已断开，正在自动重连"
		if lostErr != nil {
			errMsg = lostErr.Error()
		}
		if s.cb.onReconnect != nil {
			s.cb.onReconnect(errMsg)
		}
	}
}

func (s *sshSession) connectOnce() (*ssh.Client, string, string, error) {
	dialer := net.Dialer{
		Timeout:   10 * time.Second,
		KeepAlive: 20 * time.Second,
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	rawConn, err := dialer.DialContext(ctx, "tcp", s.serverAddr)
	if err != nil {
		return nil, "", "", err
	}

	var remoteIPv4 string
	if tcpAddr, ok := rawConn.RemoteAddr().(*net.TCPAddr); ok && tcpAddr != nil {
		if ip4 := tcpAddr.IP.To4(); ip4 != nil {
			remoteIPv4 = ip4.String()
		}
	}

	_ = rawConn.SetDeadline(time.Now().Add(12 * time.Second))
	sshConn, chans, reqs, err := ssh.NewClientConn(rawConn, s.serverAddr, s.sshCfg)
	_ = rawConn.SetDeadline(time.Time{})
	if err != nil {
		_ = rawConn.Close()
		return nil, "", "", err
	}

	s.mu.RLock()
	fp := s.fingerprint
	s.mu.RUnlock()
	return ssh.NewClient(sshConn, chans, reqs), remoteIPv4, fp, nil
}

func (s *sshSession) monitorClient(cl *ssh.Client) error {
	waitCh := make(chan error, 1)
	go func() {
		waitCh <- cl.Wait()
	}()

	kaTicker := time.NewTicker(20 * time.Second)
	defer kaTicker.Stop()

	for {
		select {
		case <-s.stopCh:
			return nil
		case <-s.reconnectCh:
			return errors.New("网络切换触发重连")
		case err := <-waitCh:
			return err
		case <-kaTicker.C:
			kaDone := make(chan error, 1)
			go func() {
				_, _, err := cl.SendRequest("keepalive@openssh.com", true, nil)
				kaDone <- err
			}()
			select {
			case err := <-kaDone:
				if err != nil {
					return err
				}
			case <-time.After(8 * time.Second):
				return errors.New("SSH 心跳超时")
			case <-s.stopCh:
				return nil
			}
		}
	}
}
