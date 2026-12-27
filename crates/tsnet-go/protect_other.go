//go:build !android

package main

func initAndroidProtect(string) {}

func protectAndroidFD(int) error { return nil }
