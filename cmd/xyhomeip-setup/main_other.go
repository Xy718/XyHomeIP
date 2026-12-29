//go:build !windows

package main

import "fmt"

func main() {
	fmt.Println("xyhomeip-setup is only supported on Windows")
}
