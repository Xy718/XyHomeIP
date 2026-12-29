//go:build windows

package main

import (
	"runtime"
	"syscall"
	"testing"
	"unsafe"
)

func TestFramelessWindowZeroRLBBordersAndHitTest(t *testing.T) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	procGetClientRect := user32.NewProc("GetClientRect")
	procClientToScreen := user32.NewProc("ClientToScreen")

	hInst, _, _ := procGetModuleHandleW.Call(0)
	clsName, _ := syscall.UTF16PtrFromString("XyHomeIPFramelessVerifyClass")
	titlePtr, _ := syscall.UTF16PtrFromString("XyHomeIPFramelessVerify")

	wc := wndClassExW{
		cbSize:        uint32(unsafe.Sizeof(wndClassExW{})),
		lpfnWndProc:   syscall.NewCallback(wndProc),
		hInstance:     hInst,
		lpszClassName: clsName,
	}
	procRegisterClassExW.Call(uintptr(unsafe.Pointer(&wc)))

	prevApp := app
	app = &trayAppState{}
	defer func() { app = prevApp }()

	hwnd, _, err := procCreateWindowExW.Call(
		0,
		uintptr(unsafe.Pointer(clsName)),
		uintptr(unsafe.Pointer(titlePtr)),
		wsOverlappedWindow,
		200, 160, 1040, 680,
		0, 0, hInst, 0,
	)
	if hwnd == 0 {
		t.Fatalf("CreateWindowExW failed: %v", err)
	}
	defer procDestroyWindow.Call(hwnd)

	app.hwnd = hwnd
	applyFramelessDWMChrome(hwnd, false)

	var wr winRect
	if ok, _, _ := procGetWindowRect.Call(hwnd, uintptr(unsafe.Pointer(&wr))); ok == 0 {
		t.Fatal("GetWindowRect failed")
	}
	var cr winRect
	if ok, _, _ := procGetClientRect.Call(hwnd, uintptr(unsafe.Pointer(&cr))); ok == 0 {
		t.Fatal("GetClientRect failed")
	}
	var topLeft winPoint
	if ok, _, _ := procClientToScreen.Call(hwnd, uintptr(unsafe.Pointer(&topLeft))); ok == 0 {
		t.Fatal("ClientToScreen failed")
	}
	clientRectScreen := winRect{
		left:   topLeft.x,
		top:    topLeft.y,
		right:  topLeft.x + (cr.right - cr.left),
		bottom: topLeft.y + (cr.bottom - cr.top),
	}

	if clientRectScreen != wr {
		t.Fatalf("expected 0px Top/Right/Left/Bottom non-client border (client==window), got window=%+v client=%+v (L=%d T=%d R=%d B=%d)",
			wr, clientRectScreen,
			clientRectScreen.left-wr.left,
			clientRectScreen.top-wr.top,
			wr.right-clientRectScreen.right,
			wr.bottom-clientRectScreen.bottom,
		)
	}

	packLP := func(x, y int32) uintptr {
		return uintptr(uint16(x)) | (uintptr(uint16(y)) << 16)
	}

	hitCases := []struct {
		name string
		x, y int32
		want uintptr
	}{
		{"top-left", wr.left + 1, wr.top + 1, htTopLeft},
		{"top-right", wr.right - 2, wr.top + 1, htTopRight},
		{"bottom-left", wr.left + 1, wr.bottom - 2, htBottomLeft},
		{"bottom-right", wr.right - 2, wr.bottom - 2, htBottomRight},
		{"left", wr.left + 2, (wr.top + wr.bottom) / 2, htLeft},
		{"right", wr.right - 2, (wr.top + wr.bottom) / 2, htRight},
		{"top", (wr.left + wr.right) / 2, wr.top + 2, htTop},
		{"bottom", (wr.left + wr.right) / 2, wr.bottom - 2, htBottom},
		{"center-client", (wr.left + wr.right) / 2, (wr.top + wr.bottom) / 2, htClient},
	}
	for _, tc := range hitCases {
		got := wndProc(hwnd, wmNCHitTest, 0, packLP(tc.x, tc.y))
		if got != tc.want {
			t.Fatalf("WM_NCHITTEST(%s at %d,%d) = %d, want %d", tc.name, tc.x, tc.y, got, tc.want)
		}
	}
}
